// ============================================================================
// SERVIDOR BACKEND - PLATAFORMA DE HÁBITOS E METAS (PAP)
// ============================================================================
const express = require('express');
const sql = require('mssql');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const path = require('path');
const nodemailer = require('nodemailer');

// Configuração do envio de e-mails (lê as variáveis de ambiente no Render.com)
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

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
    secret: 'chave_secreta_pap_2026',
    resave: false,
    saveUninitialized: false
}));

// 3. Proteger a Área Pessoal antes de entregar os ficheiros estáticos
app.get('/area_pessoal.html', (req, res, next) => {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }
    next();
});

// Aponta o servidor para a subpasta 'HTML' onde estão as páginas e o style.css
app.use(express.static(path.join(__dirname, 'HTML')));

// ============================================================================
// 4. ROTA DE REGISTO DE UTILIZADOR COM CONFIRMAÇÃO DE SENHA E E-MAIL (/registo)
// ============================================================================
app.post('/registo', async (req, res) => {
    const { nome, email, password, confirm_password } = req.body;

    // 1. Validar no servidor se as duas palavras-passe coincidem
    if (!password || password !== confirm_password) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('As palavras-passe não coincidem.'));
    }

    if (password.length < 6) {
        return res.redirect('/login.html?erro=' + encodeURIComponent('A palavra-passe deve ter pelo menos 6 caracteres.'));
    }

    try {
        const passwordHash = await bcrypt.hash(password, 10);
        // Gera um código numérico aleatório de 6 dígitos
        const codigoVerificacao = Math.floor(100000 + Math.random() * 900000).toString();

        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('nome', sql.NVarChar(100), nome.trim())
            .input('email', sql.NVarChar(150), email.trim())
            .input('hash', sql.NVarChar(255), passwordHash)
            .input('codigo', sql.NVarChar(10), codigoVerificacao)
            .query(`
                INSERT INTO Utilizadores (Nome, Email, Password_Hash, Email_Verificado, Codigo_Verificacao)
                VALUES (@nome, @email, @hash, 0, @codigo)
            `);

        // Mostra o código na consola como segurança extra durante testes/apresentação
        console.log(`[VERIFICAÇÃO] Código para ${email}: ${codigoVerificacao}`);

        // Tenta enviar o e-mail com o código
        try {
            await transporter.sendMail({
                from: `"Plataforma Hábitos PAP" <${process.env.EMAIL_USER || 'teu_email@gmail.com'}>`,
                to: email.trim(),
                subject: 'Código de Confirmação de Conta',
                text: `Olá ${nome},\n\nO teu código de confirmação para ativar a tua conta é: ${codigoVerificacao}\n\nIntroduz este código na página de início de sessão.`
            });
        } catch (mailErr) {
            console.error('Aviso: Não foi possível enviar o e-mail (usa o código da consola):', mailErr.message);
        }

        res.redirect(`/login.html?verificar=${encodeURIComponent(email.trim())}&sucesso=${encodeURIComponent('Conta criada! Insere o código de 6 dígitos enviado para o teu e-mail.')}`);
    } catch (err) {
        console.error('Erro no registo:', err);
        res.redirect('/login.html?erro=' + encodeURIComponent('Erro ao criar conta (este e-mail já pode estar registado).'));
    }
});

// ============================================================================
// 4B. ROTA PARA CONFIRMAR O CÓDIGO DO E-MAIL (/verificar-email)
// ============================================================================
app.post('/verificar-email', async (req, res) => {
    const { email, codigo } = req.body;

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('email', sql.NVarChar(150), email.trim())
            .input('codigo', sql.NVarChar(10), codigo.trim())
            .query('SELECT ID_Utilizador FROM Utilizadores WHERE Email = @email AND Codigo_Verificacao = @codigo');

        if (result.recordset.length === 0) {
            return res.redirect(`/login.html?verificar=${encodeURIComponent(email.trim())}&erro=${encodeURIComponent('Código inválido. Verifica os 6 dígitos e tenta novamente.')}`);
        }

        await pool.request()
            .input('email', sql.NVarChar(150), email.trim())
            .query('UPDATE Utilizadores SET Email_Verificado = 1, Codigo_Verificacao = NULL WHERE Email = @email');

        res.redirect('/login.html?sucesso=' + encodeURIComponent('E-mail confirmado com sucesso! Já podes iniciar sessão.'));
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

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('email', sql.NVarChar(150), email.trim())
            .query('SELECT Nome, Email_Verificado FROM Utilizadores WHERE Email = @email');

        const utilizador = result.recordset[0];

        if (!utilizador) {
            return res.redirect(`/login.html?verificar=${encodeURIComponent(email.trim())}&erro=${encodeURIComponent('Não encontrámos nenhuma conta com esse e-mail.')}`);
        }

        if (utilizador.Email_Verificado) {
            return res.redirect('/login.html?sucesso=' + encodeURIComponent('Essa conta já está ativa! Podes iniciar sessão.'));
        }

        // Gera um novo código de 6 dígitos e substitui o antigo na base de dados
        const novoCodigo = Math.floor(100000 + Math.random() * 900000).toString();

        await pool.request()
            .input('email', sql.NVarChar(150), email.trim())
            .input('codigo', sql.NVarChar(10), novoCodigo)
            .query('UPDATE Utilizadores SET Codigo_Verificacao = @codigo WHERE Email = @email');

        console.log(`[REENVIO] Novo código para ${email.trim()}: ${novoCodigo}`);

        try {
            await transporter.sendMail({
                from: `"Plataforma Hábitos PAP" <${transporter.options.auth.user}>`,
                to: email.trim(),
                subject: 'Novo Código de Confirmação de Conta',
                text: `Olá ${utilizador.Nome},\n\nPediste um novo código de ativação. O teu novo código de 6 dígitos é: ${novoCodigo}`
            });
        } catch (mailErr) {
            console.error('Aviso: Não foi possível reenviar o e-mail (usa o código da consola):', mailErr.message);
        }

        res.redirect(`/login.html?verificar=${encodeURIComponent(email.trim())}&sucesso=${encodeURIComponent('Enviámos um novo código de 6 dígitos para o teu e-mail!')}`);
    } catch (err) {
        console.error('Erro ao reenviar código:', err);
        res.redirect(`/login.html?verificar=${encodeURIComponent(email.trim())}&erro=${encodeURIComponent('Erro interno ao tentar reenviar o código.')}`);
    }
});

// ============================================================================
// 5. ROTA DE INÍCIO DE SESSÃO (/login)
// ============================================================================
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    try {
        const pool = await sql.connect(dbConfig);
        const result = await pool.request()
            .input('email', sql.NVarChar(150), email.trim())
            .query('SELECT * FROM Utilizadores WHERE Email = @email');

        const utilizador = result.recordset[0];

        if (utilizador && await bcrypt.compare(password, utilizador.Password_Hash)) {
            // Bloqueia o acesso se o e-mail ainda não tiver sido confirmado
            if (!utilizador.Email_Verificado) {
                return res.redirect(`/login.html?verificar=${encodeURIComponent(email.trim())}&erro=${encodeURIComponent('A tua conta ainda não está ativa. Insere o código enviado para o teu e-mail.')}`);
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
// Middleware auxiliar para garantir que só utilizadores autenticados usam estas rotas
function exigirLogin(req, res, next) {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }
    next();
}

// ============================================================================
// ROTAS DE ESCRITA DA ÁREA PESSOAL (METAS, EVOLUÇÃO E COMPARAÇÃO)
// ============================================================================

// A. CRIAR NOVA META (/criar-meta)
app.post('/criar-meta', exigirLogin, async (req, res) => {
    const { categoria, titulo_meta, tipo_prazo, data_fim } = req.body;
    const userId = req.session.userId;

    // Se a meta for contínua (0) ou não tiver data, envia null para o SQL Server
    const isTemporaria = tipo_prazo === '1' ? 1 : 0;
    const dataLimite = (isTemporaria === 1 && data_fim) ? data_fim : null;

    try {
        const pool = await sql.connect(dbConfig);
        await pool.request()
            .input('userId', sql.Int, userId)
            .input('categoria', sql.Int, parseInt(categoria, 10))
            .input('titulo', sql.NVarChar(150), titulo_meta)
            .input('tipoPrazo', sql.Bit, isTemporaria)
            .input('dataFim', sql.Date, dataLimite)
            .query(`
                INSERT INTO Metas (ID_Utilizador, Categoria, Titulo_Meta, Tipo_Prazo, Data_Fim)
                VALUES (@userId, @categoria, @titulo, @tipoPrazo, @dataFim)
            `);

        res.send('<script>alert("Meta guardada com sucesso!"); window.location.href="/area_pessoal.html";</script>');
    } catch (err) {
        console.error('Erro ao criar meta:', err);
        res.send('<script>alert("Erro ao guardar a meta. Verifica os dados."); window.location.href="/area_pessoal.html";</script>');
    }
});

// B. REGISTAR EVOLUÇÃO DIÁRIA (/registar-evolucao)
app.post('/registar-evolucao', exigirLogin, async (req, res) => {
    const { id_meta, satisfacao, progresso, anotacao } = req.body;
    const userId = req.session.userId;
    const textoAnotacao = (anotacao && anotacao.trim() !== '') ? anotacao.trim() : null;

    try {
        const pool = await sql.connect(dbConfig);

        // Confirmar que a meta selecionada pertence mesmo ao utilizador autenticado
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
            .input('anotacao', sql.NVarChar(1000), textoAnotacao)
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

// C. ATIVAR / DESATIVAR COMPARAÇÃO ENTRE METAS (/ativar-comparacao)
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
// ROTA DE LEITURA DA ÁREA PESSOAL (DEVOLVE DADOS EM JSON)
// ============================================================================
app.get('/api/dados-pessoais', exigirLogin, async (req, res) => {
    const userId = req.session.userId;

    try {
        const pool = await sql.connect(dbConfig);

        // 1. Dados do utilizador (Nome e estado da comparação)
        const userResult = await pool.request()
            .input('userId', sql.Int, userId)
            .query('SELECT Nome, Comparacao_Ativada FROM Utilizadores WHERE ID_Utilizador = @userId');

        // 2. Metas criadas pelo utilizador
        const metasResult = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT ID_Meta, Categoria, Titulo_Meta, Tipo_Prazo, Data_Inicio, Data_Fim, Estado
                FROM Metas
                WHERE ID_Utilizador = @userId
                ORDER BY ID_Meta DESC
            `);

        // 3. Histórico de registos de evolução associados às metas do utilizador
        const registosResult = await pool.request()
            .input('userId', sql.Int, userId)
            .query(`
                SELECT r.*, m.Titulo_Meta, m.Categoria
                FROM Registos_Evolucao r
                INNER JOIN Metas m ON r.ID_Meta = m.ID_Meta
                WHERE m.ID_Utilizador = @userId
                ORDER BY r.ID_Registo DESC
            `);

        res.json({
            utilizador: userResult.recordset[0],
            metas: metasResult.recordset,
            registos: registosResult.recordset
        });
    } catch (err) {
        console.error('Erro ao ler dados pessoais:', err);
        res.status(500).json({ erro: 'Erro ao carregar os dados da base de dados.' });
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