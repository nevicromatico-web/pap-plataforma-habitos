// ============================================================================
// SERVIDOR BACKEND - PLATAFORMA DE HÁBITOS E METAS (PAP)
// ============================================================================
const express = require('express');
const sql = require('mssql');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const path = require('path');
const crypto = require('crypto');

// Configuração da encriptação simétrica AES-256-GCM (metas e anotações)
// No Render, define ENCRYPTION_KEY nas Environment Variables (e não a mudes depois)
const ENCRYPTION_KEY = crypto
    .createHash('sha256')
    .update(process.env.ENCRYPTION_KEY || 'chave_local_pap_2026_aes_gcm')
    .digest();

function encriptarTexto(texto) {
    if (!texto || String(texto).trim() === '') return null;
    const limpo = String(texto).trim();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
    const cifrado = Buffer.concat([cipher.update(limpo, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('base64')}:${authTag.toString('base64')}:${cifrado.toString('base64')}`;
}

function desencriptarTexto(textoCifrado) {
    if (!textoCifrado) return null;
    const partes = String(textoCifrado).split(':');
    // Compatibilidade com registos antigos ainda não encriptados
    if (partes.length !== 3) return textoCifrado;

    try {
        const iv = Buffer.from(partes[0], 'base64');
        const authTag = Buffer.from(partes[1], 'base64');
        if (iv.length !== 12 || authTag.length !== 16) return textoCifrado;

        const conteudo = Buffer.from(partes[2], 'base64');
        const decipher = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
        decipher.setAuthTag(authTag);
        return Buffer.concat([decipher.update(conteudo), decipher.final()]).toString('utf8');
    } catch (err) {
        console.error('Erro ao desencriptar:', err.message);
        return '[Erro ao desencriptar]';
    }
}

function escaparHtml(texto) {
    return String(texto)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Envio real de e-mails via API HTTPS (Brevo - porta 443, não bloqueada pelo Render)
async function enviarEmailConfirmacao({ paraEmail, paraNome, codigo, assunto, textoIntro }) {
    const apiKey = process.env.BREVO_API_KEY;
    const remetente = process.env.EMAIL_USER;

    if (!apiKey || !remetente) {
        throw new Error('Variáveis BREVO_API_KEY ou EMAIL_USER em falta no servidor.');
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
        const resposta = await fetch('https://api.brevo.com/v3/smtp/email', {
            method: 'POST',
            headers: {
                'accept': 'application/json',
                'content-type': 'application/json',
                'api-key': apiKey
            },
            body: JSON.stringify({
                sender: {
                    name: 'Plataforma de Hábitos e Metas',
                    email: remetente
                },
                to: [{ email: paraEmail, name: paraNome || paraEmail }],
                subject: assunto,
                textContent: `Olá ${paraNome},\n\n${textoIntro}\n\nCódigo de verificação: ${codigo}\n\nSe não criaste nenhuma conta, podes ignorar este e-mail.`,
                htmlContent: `
                    <div style="font-family: Arial, sans-serif; color: #2C3E50; line-height: 1.5;">
                        <h2 style="margin-bottom: 8px;">Plataforma de Hábitos e Metas</h2>
                        <p>Olá ${escaparHtml(paraNome)},</p>
                        <p>${escaparHtml(textoIntro)}</p>
                        <p style="font-size: 28px; font-weight: bold; letter-spacing: 6px; background: #E8EEF2; display: inline-block; padding: 12px 20px; border-radius: 6px; margin: 12px 0;">${escaparHtml(codigo)}</p>
                        <p style="font-size: 13px; color: #556066;">Se não criaste nenhuma conta, podes ignorar este e-mail.</p>
                    </div>
                `
            }),
            signal: controller.signal
        });

        if (!resposta.ok) {
            const detalhe = await resposta.text();
            throw new Error(`Brevo respondeu ${resposta.status}: ${detalhe}`);
        }
    } finally {
        clearTimeout(timeout);
    }
}

const app = express();
const PORT = process.env.PORT || 3000;

// 1. Configuração da ligação ao Microsoft SQL Server (Somee.com)
const dbConfig = {
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    server: process.env.DB_SERVER,
    database: process.env.DB_NAME,
    options: {
        encrypt: true,
        trustServerCertificate: true
    }
};

// 2. Middlewares (leitura de formulários e gestão de sessões)
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(session({
    secret: process.env.SESSION_SECRET || 'chave_secreta_pap_2026',
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 1000 * 60 * 60 * 24 * 7, // Mantém a sessão ativa por 7 dias
        httpOnly: true,
        sameSite: 'lax'
    }
}));

// 3. Proteger a Área Pessoal e saltar o login se já houver sessão ativa
app.get('/area_pessoal.html', (req, res, next) => {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }
    next();
});

app.get('/login.html', (req, res, next) => {
    if (req.session.userId) {
        return res.redirect('/area_pessoal.html');
    }
    next();
});

// Aponta o servidor para a subpasta 'HTML' onde estão as páginas e o style.css
app.use(express.static(path.join(__dirname, 'HTML')));

// Rota leve para as páginas informativas saberem se há sessão iniciada
app.get('/api/sessao', (req, res) => {
    if (req.session.userId) {
        return res.json({ logado: true, nome: req.session.userName });
    }
    res.json({ logado: false });
});

// ============================================================================
// 4. ROTA DE REGISTO DE UTILIZADOR COM CONFIRMAÇÃO DE SENHA E E-MAIL (/registo)
// ============================================================================
app.post('/registo', async (req, res) => {
    const { nome, email, password, confirm_password } = req.body;

    if (!nome || !email || !nome.trim() || !email.trim()) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('Preenche o nome e o e-mail.'));
    }

    if (!password || password !== confirm_password) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('As palavras-passe não coincidem.'));
    }

    if (password.length < 6) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('A palavra-passe deve ter pelo menos 6 caracteres.'));
    }

    const nomeLimpo = nome.trim();
    const emailLimpo = email.trim().toLowerCase();

    try {
        const passwordHash = await bcrypt.hash(password, 10);
        const codigoVerificacao = crypto.randomInt(100000, 1000000).toString();

        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('nome', sql.NVarChar(100), nomeLimpo)
            .input('email', sql.NVarChar(150), emailLimpo)
            .input('hash', sql.NVarChar(255), passwordHash)
            .input('codigo', sql.NVarChar(10), codigoVerificacao)
            .query(`
                INSERT INTO Utilizadores (Nome, Email, Password_Hash, Email_Verificado, Codigo_Verificacao)
                VALUES (@nome, @email, @hash, 0, @codigo)
            `);

        let tipoAviso = 'sucesso';
        let mensagem = 'Conta criada! Enviámos um código de 6 dígitos para o teu e-mail (verifica também a pasta de Spam / Lixo eletrónico).';

        try {
            await enviarEmailConfirmacao({
                paraEmail: emailLimpo,
                paraNome: nomeLimpo,
                codigo: codigoVerificacao,
                assunto: 'Código de Confirmação de Conta',
                textoIntro: 'O teu código de confirmação para ativar a tua conta é:'
            });
        } catch (mailErr) {
            console.error('Erro ao enviar e-mail via Brevo:', mailErr.message);
            console.log(`[CONTINGÊNCIA] Código para ${emailLimpo}: ${codigoVerificacao}`);
            tipoAviso = 'erro';
            mensagem = 'Conta criada, mas não foi possível enviar o e-mail neste momento. Clica em "Reenviar código" daqui a instantes.';
        }

        res.redirect(`/login.html?verificar=${encodeURIComponent(emailLimpo)}&${tipoAviso}=${encodeURIComponent(mensagem)}`);
    } catch (err) {
        console.error('Erro no registo:', err);
        res.redirect('/login.html?erro=' + encodeURIComponent('Erro ao criar conta (este e-mail já pode estar registado).'));
    }
});

// ============================================================================
// 4B. ROTA PARA CONFIRMAR O CÓDIGO DO E-MAIL (/verificar-email) + AUTO-LOGIN
// ============================================================================
app.post('/verificar-email', async (req, res) => {
    const { email, codigo } = req.body;

    if (!email || !codigo) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('Preenche o e-mail e o código de 6 dígitos.'));
    }

    const emailLimpo = email.trim().toLowerCase();
    const codigoLimpo = codigo.trim();

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('email', sql.NVarChar(150), emailLimpo)
            .input('codigo', sql.NVarChar(10), codigoLimpo)
            .query('SELECT ID_Utilizador, Nome FROM Utilizadores WHERE Email = @email AND Codigo_Verificacao = @codigo');

        if (result.recordset.length === 0) {
            return res.redirect(`/login.html?verificar=${encodeURIComponent(emailLimpo)}&erro=${encodeURIComponent('Código inválido. Verifica os 6 dígitos e tenta novamente.')}`);
        }

        const utilizador = result.recordset[0];

        await pool.request()
            .input('email', sql.NVarChar(150), emailLimpo)
            .query('UPDATE Utilizadores SET Email_Verificado = 1, Codigo_Verificacao = NULL WHERE Email = @email');

        // Inicia sessão automaticamente após validar o código
        req.session.userId = utilizador.ID_Utilizador;
        req.session.userName = utilizador.Nome;

        res.redirect('/area_pessoal.html');
    } catch (err) {
        console.error('Erro na verificação de e-mail:', err);
        res.redirect('/login.html?erro=' + encodeURIComponent('Erro interno ao validar o código.'));
    }
});

// ============================================================================
// 4C. ROTA PARA REENVIAR CÓDIGO DE VERIFICAÇÃO (/reenviar-codigo)
// ============================================================================
app.post('/reenviar-codigo', async (req, res) => {
    const { email } = req.body;

    if (!email || email.trim() === '') {
        return res.redirect('/login.html?verificar=&erro=' + encodeURIComponent('Escreve o teu e-mail primeiro para reenviar o código.'));
    }

    const emailLimpo = email.trim().toLowerCase();

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('email', sql.NVarChar(150), emailLimpo)
            .query('SELECT Nome, Email_Verificado FROM Utilizadores WHERE Email = @email');

        const utilizador = result.recordset[0];

        if (!utilizador) {
            return res.redirect(`/login.html?verificar=${encodeURIComponent(emailLimpo)}&erro=${encodeURIComponent('Não encontrámos nenhuma conta com esse e-mail.')}`);
        }

        if (utilizador.Email_Verificado) {
            return res.redirect('/login.html?sucesso=' + encodeURIComponent('Essa conta já está ativa! Podes iniciar sessão.'));
        }

        const novoCodigo = crypto.randomInt(100000, 1000000).toString();

        await pool.request()
            .input('email', sql.NVarChar(150), emailLimpo)
            .input('codigo', sql.NVarChar(10), novoCodigo)
            .query('UPDATE Utilizadores SET Codigo_Verificacao = @codigo WHERE Email = @email');

        let tipoAviso = 'sucesso';
        let mensagemReenvio = 'Enviámos um novo código de 6 dígitos para o teu e-mail (verifica também a pasta de Spam / Lixo eletrónico)!';

        try {
            await enviarEmailConfirmacao({
                paraEmail: emailLimpo,
                paraNome: utilizador.Nome,
                codigo: novoCodigo,
                assunto: 'Novo Código de Confirmação de Conta',
                textoIntro: 'Pediste um novo código de ativação. O teu novo código de 6 dígitos é:'
            });
        } catch (mailErr) {
            console.error('Erro ao reenviar e-mail via Brevo:', mailErr.message);
            console.log(`[CONTINGÊNCIA REENVIO] Novo código para ${emailLimpo}: ${novoCodigo}`);
            tipoAviso = 'erro';
            mensagemReenvio = 'Não foi possível reenviar o e-mail neste momento. Tenta novamente dentro de instantes.';
        }

        res.redirect(`/login.html?verificar=${encodeURIComponent(emailLimpo)}&${tipoAviso}=${encodeURIComponent(mensagemReenvio)}`);
    } catch (err) {
        console.error('Erro ao reenviar código:', err);
        res.redirect(`/login.html?verificar=${encodeURIComponent(emailLimpo)}&erro=${encodeURIComponent('Erro interno ao tentar reenviar o código.')}`);
    }
});

// ============================================================================
// 5. ROTA DE INÍCIO DE SESSÃO (/login)
// ============================================================================
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('Preenche o e-mail e a palavra-passe.'));
    }

    const emailLimpo = email.trim().toLowerCase();

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('email', sql.NVarChar(150), emailLimpo)
            .query('SELECT * FROM Utilizadores WHERE Email = @email');

        const utilizador = result.recordset[0];

        if (utilizador && await bcrypt.compare(password, utilizador.Password_Hash)) {
            if (!utilizador.Email_Verificado) {
                return res.redirect(`/login.html?verificar=${encodeURIComponent(emailLimpo)}&erro=${encodeURIComponent('A tua conta ainda não está ativa. Insere o código de verificação.')}`);
            }

            req.session.userId = utilizador.ID_Utilizador;
            req.session.userName = utilizador.Nome;
            return res.redirect('/area_pessoal.html');
        } else {
            return res.redirect('/login.html?erro=' + encodeURIComponent('E-mail ou palavra-passe incorretos.'));
        }
    } catch (err) {
        console.error('Erro no login:', err);
        res.status(500).send('Erro interno no servidor.');
    }
});

// 6. ROTA PARA TERMINAR SESSÃO (/logout)
app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/index.html');
});

function exigirLogin(req, res, next) {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }
    next();
}

// ============================================================================
// ROTAS DE ESCALAS DE PROGRESSO (MODELOS DO SITE + PERSONALIZADAS)
// ============================================================================
app.get('/api/escalas', exigirLogin, async (req, res) => {
    const userId = req.session.userId;

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT ID_Escala, ID_Utilizador, Nome_Escala, Nivel_1, Nivel_2, Nivel_3, Nivel_4, Nivel_5
                FROM Escalas_Progresso
                WHERE ID_Utilizador IS NULL OR ID_Utilizador = @userId
                ORDER BY CASE WHEN ID_Utilizador IS NULL THEN 0 ELSE 1 END, ID_Escala ASC
            `);

        res.json(result.recordset);
    } catch (err) {
        console.error('Erro ao carregar escalas:', err);
        res.status(500).json({ erro: 'Erro ao carregar as escalas de progresso.' });
    }
});

app.post('/criar-escala', exigirLogin, async (req, res) => {
    const { nome_escala, nivel_1, nivel_2, nivel_3, nivel_4, nivel_5 } = req.body;
    const userId = req.session.userId;

    if (!nome_escala || !nivel_1 || !nivel_2 || !nivel_3 || !nivel_4 || !nivel_5) {
        return res.send('<script>alert("Preenche o nome e os 5 níveis da escala."); window.location.href="/area_pessoal.html";</script>');
    }

    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('userId', sql.Int, userId)
            .input('nome', sql.NVarChar(100), nome_escala.trim())
            .input('n1', sql.NVarChar(200), nivel_1.trim())
            .input('n2', sql.NVarChar(200), nivel_2.trim())
            .input('n3', sql.NVarChar(200), nivel_3.trim())
            .input('n4', sql.NVarChar(200), nivel_4.trim())
            .input('n5', sql.NVarChar(200), nivel_5.trim())
            .query(`
                INSERT INTO Escalas_Progresso (ID_Utilizador, Nome_Escala, Nivel_1, Nivel_2, Nivel_3, Nivel_4, Nivel_5)
                VALUES (@userId, @nome, @n1, @n2, @n3, @n4, @n5)
            `);

        res.send('<script>alert("Escala personalizada criada com sucesso!"); window.location.href="/area_pessoal.html";</script>');
    } catch (err) {
        console.error('Erro ao criar escala:', err);
        res.send('<script>alert("Erro ao guardar a escala personalizada."); window.location.href="/area_pessoal.html";</script>');
    }
});

// ============================================================================
// ROTAS DE ESCRITA DA ÁREA PESSOAL (METAS, EVOLUÇÃO E COMPARAÇÃO)
// ============================================================================

app.post('/criar-meta', exigirLogin, async (req, res) => {
    const { categoria, titulo_meta, tipo_prazo, data_fim, id_escala } = req.body;
    const userId = req.session.userId;

    const tituloCifrado = encriptarTexto(titulo_meta);
    if (!tituloCifrado) {
        return res.send('<script>alert("Escreve um título para a meta."); window.location.href="/area_pessoal.html";</script>');
    }

    if (tituloCifrado.length > 500) {
        return res.send('<script>alert("O título da meta é demasiado longo."); window.location.href="/area_pessoal.html";</script>');
    }

    const isTemporaria = tipo_prazo === '1' ? 1 : 0;
    const dataLimite = (isTemporaria === 1 && data_fim) ? data_fim : null;
    const idEscalaNum = id_escala ? parseInt(id_escala, 10) : null;

    try {
        const pool = await sql.connect(dbConfig);

        let idEscalaFinal = null;
        if (idEscalaNum && !Number.isNaN(idEscalaNum)) {
            const checkEscala = await pool.request()
                .input('idEscala', sql.Int, idEscalaNum)
                .input('userId', sql.Int, userId)
                .query('SELECT ID_Escala FROM Escalas_Progresso WHERE ID_Escala = @idEscala AND (ID_Utilizador IS NULL OR ID_Utilizador = @userId)');

            if (checkEscala.recordset.length > 0) {
                idEscalaFinal = idEscalaNum;
            }
        }

        await pool.request()
            .input('userId', sql.Int, userId)
            .input('categoria', sql.TinyInt, parseInt(categoria, 10))
            .input('titulo', sql.NVarChar(500), tituloCifrado)
            .input('tipoPrazo', sql.Bit, isTemporaria)
            .input('dataFim', sql.Date, dataLimite)
            .input('idEscala', sql.Int, idEscalaFinal)
            .query(`
                INSERT INTO Metas (ID_Utilizador, Categoria, Titulo_Meta, Tipo_Prazo, Data_Fim, ID_Escala)
                VALUES (@userId, @categoria, @titulo, @tipoPrazo, @dataFim, @idEscala)
            `);

        res.send('<script>alert("Meta guardada com sucesso!"); window.location.href="/area_pessoal.html";</script>');
    } catch (err) {
        console.error('Erro ao criar meta:', err);
        res.send('<script>alert("Erro ao guardar a meta. Verifica os dados."); window.location.href="/area_pessoal.html";</script>');
    }
});

app.post('/registar-evolucao', exigirLogin, async (req, res) => {
    const { id_meta, satisfacao, progresso, anotacao } = req.body;
    const userId = req.session.userId;
    const textoAnotacao = (anotacao && anotacao.trim() !== '') ? anotacao.trim() : null;
    const anotacaoCifrada = encriptarTexto(textoAnotacao);

    try {
        const pool = await sql.connect(dbConfig);

        const checkMeta = await pool.request()
            .input('idMeta', sql.Int, parseInt(id_meta, 10))
            .input('userId', sql.Int, userId)
            .query('SELECT ID_Meta FROM Metas WHERE ID_Meta = @idMeta AND ID_Utilizador = @userId');

        if (checkMeta.recordset.length === 0) {
            return res.send('<script>alert("Meta inválida."); window.location.href="/area_pessoal.html";</script>');
        }

        await pool.request()
            .input('idMeta', sql.Int, parseInt(id_meta, 10))
            .input('satisfacao', sql.Int, parseInt(satisfacao, 10))
            .input('progresso', sql.Int, parseInt(progresso, 10))
            .input('anotacao', sql.NVarChar(sql.MAX), anotacaoCifrada)
            .query(`
                INSERT INTO Registos_Evolucao (ID_Meta, Satisfacao, Progresso, Anotacao)
                VALUES (@idMeta, @satisfacao, @progresso, @anotacao)
            `);

        res.send('<script>alert("Evolução registada com sucesso!"); window.location.href="/area_pessoal.html";</script>');
    } catch (err) {
        console.error('Erro ao registar evolução:', err);
        res.send('<script>alert("Erro ao gravar o registo."); window.location.href="/area_pessoal.html";</script>');
    }
});

app.post('/ativar-comparacao', exigirLogin, async (req, res) => {
    const userId = req.session.userId;

    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                UPDATE Utilizadores
                SET Comparacao_Ativada = CASE WHEN Comparacao_Ativada = 1 THEN 0 ELSE 1 END
                WHERE ID_Utilizador = @userId
            `);

        res.send('<script>alert("Estado da comparação atualizado!"); window.location.href="/area_pessoal.html";</script>');
    } catch (err) {
        console.error('Erro ao alterar comparação:', err);
        res.send('<script>alert("Erro ao atualizar a opção de comparação."); window.location.href="/area_pessoal.html";</script>');
    }
});

// ============================================================================
// ROTA DE LEITURA DA ÁREA PESSOAL (DEVOLVE DADOS DESENCRIPTADOS EM JSON)
// ============================================================================
app.get('/api/dados-pessoais', exigirLogin, async (req, res) => {
    const userId = req.session.userId;

    try {
        const pool = await sql.connect(dbConfig);

        const userResult = await pool.request()
            .input('userId', sql.Int, userId)
            .query('SELECT Nome, Comparacao_Ativada FROM Utilizadores WHERE ID_Utilizador = @userId');

        const metasResult = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT m.ID_Meta, m.Categoria, m.Titulo_Meta, m.Tipo_Prazo, m.Data_Inicio, m.Data_Fim, m.Estado,
                       m.ID_Escala, e.Nome_Escala, e.Nivel_1, e.Nivel_2, e.Nivel_3, e.Nivel_4, e.Nivel_5
                FROM Metas m
                LEFT JOIN Escalas_Progresso e ON m.ID_Escala = e.ID_Escala
                WHERE m.ID_Utilizador = @userId
                ORDER BY m.ID_Meta DESC
            `);

        const registosResult = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT r.*, m.Titulo_Meta, m.Categoria
                FROM Registos_Evolucao r
                INNER JOIN Metas m ON r.ID_Meta = m.ID_Meta
                WHERE m.ID_Utilizador = @userId
                ORDER BY r.ID_Registo DESC
            `);

        const metasDesencriptadas = metasResult.recordset.map(m => ({
            ...m,
            Titulo_Meta: desencriptarTexto(m.Titulo_Meta)
        }));

        const registosDesencriptados = registosResult.recordset.map(r => ({
            ...r,
            Titulo_Meta: desencriptarTexto(r.Titulo_Meta),
            Anotacao: desencriptarTexto(r.Anotacao)
        }));

        res.json({
            utilizador: userResult.recordset[0],
            metas: metasDesencriptadas,
            registos: registosDesencriptados
        });
    } catch (err) {
        console.error('Erro ao ler dados pessoais:', err);
        res.status(500).json({ erro: 'Erro ao carregar os dados da base de dados.' });
    }
});

// ============================================================================
// ROTAS DE GESTÃO DE METAS (CONCLUIR, ABANDONAR E APAGAR)
// ============================================================================

// 1. Alterar estado da meta (2 = Concluída, 3 = Abandonada)
app.post('/alterar-estado-meta', exigirLogin, async (req, res) => {
    const { id_meta, novo_estado } = req.body;
    const userId = req.session.userId;
    const estadoNum = parseInt(novo_estado, 10);

    if (![1, 2, 3].includes(estadoNum)) {
        return res.redirect('/area_pessoal.html');
    }

    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('idMeta', sql.Int, parseInt(id_meta, 10))
            .input('userId', sql.Int, userId)
            .input('estado', sql.TinyInt, estadoNum)
            .query(`
                UPDATE Metas 
                SET Estado = @estado 
                WHERE ID_Meta = @idMeta AND ID_Utilizador = @userId
            `);

        res.redirect('/area_pessoal.html');
    } catch (err) {
        console.error('Erro ao alterar estado da meta:', err);
        res.redirect('/area_pessoal.html');
    }
});

// 2. Apagar meta (e os seus registos via ON DELETE CASCADE)
app.post('/apagar-meta', exigirLogin, async (req, res) => {
    const { id_meta } = req.body;
    const userId = req.session.userId;

    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('idMeta', sql.Int, parseInt(id_meta, 10))
            .input('userId', sql.Int, userId)
            .query(`
                DELETE FROM Metas 
                WHERE ID_Meta = @idMeta AND ID_Utilizador = @userId
            `);

        res.redirect('/area_pessoal.html');
    } catch (err) {
        console.error('Erro ao apagar meta:', err);
        res.redirect('/area_pessoal.html');
    }
});

// Arrancar o servidor e testar a ligação ao SQL Server
sql.connect(dbConfig)
    .then(() => {
        console.log('Ligação ao SQL Server (PlataformaHabitos) estabelecida com sucesso!');
        app.listen(PORT, () => {
            console.log(`Servidor a correr em: http://localhost:${PORT}`);
        });
    })
    .catch(err => {
        console.error('Falha ao ligar ao SQL Server:', err);
    });
