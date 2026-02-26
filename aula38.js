require ('dotenv').config();

const express = require('express');
const jwt = require('jsonwebtoken');

const app = express();

//MIDLEWARE GLOBAL (TRADUTOR DE JSON)
app.use(express.json());

const PORT = process.env.PORT || 3000;



const JWT_SECRET = process.env.JWT_SECRET;

if(!JWT_SECRET){
    console.error('FATAL ERROR: JWT_SECRET não encontrado no ambiente!');
    process.exit(1);
}

const usuarios = [
    {id: 1, nome: 'Silas', email: 'silas@ifmg.edu.br',  senha: '123456', role: 'aluno'},
    {id: 2, nome: 'Serjao', email: 'serjao@ifmg.edu.br',  senha: '123456', role: 'professor'},
    {id: 3, nome: 'Onça', email: 'onca@ifmg.edu.br',  senha: '123456', role: 'admin'}
];


function buscarUsuarioPorCredenciais (email,senha){

    return usuarios.find((usuario)=> usuario.email === email && usuario.senha === senha);

}

function gerarToken (usuario){

    const payload = {
        id: usuario.id,
        nome: usuario.nome,
        role: usuario.role
    };

    return jwt.sign(payload, JWT_SECRET, {expiresIn:'1h'});

}



//AUTH MIDDLEWARE

function authMiddleware(req,res,next){

    const authHeader = req.headers.authorization;

    if (!authHeader){
        console.log('Autenticação negada por ausência do header Authorization');
        return res.status(401).json({erro: 'Token não enviado'});
    }


    const [scheme, token] = authHeader.split(' ');


    if (scheme !== 'Bearer' || !token){
        console.log ('Formato de token invalido, esperado Bearer Token');
        return res.status(401).json({erro: 'Formato de token inválido'});
    }


    try{
        
        const payload = jwt.verify(token,JWT_SECRET);
        req.user = payload;

        console.log (`Usuario: ${payload.nome} auntenticado como ${payload.role}`);
        return next();


    }catch(erro){

        console.log(`Token Rejeitado Motivo: ${erro.message}`);
        return res.status(403).json({erro: 'Token invalido ou expirado'});
        
    }
   
}


//autorização

function authorizeRoles(...rolesPermitidas){
    return (req, res, next)=>{
        
        if(!req.user){
            console.log('Usuario nao autenticaso');
            return res.status(401).json({erro: 'Usuario nao autenticado'});

        }


        const roleAutorizada = rolesPermitidas.includes(req.user.role);

        if (!roleAutorizada){
            console.log(`Role bloqueada ${req.user.role}. Roles Permitidas ${rolesPermitidas.join(', ')}`);
            return res.status(403).json({erro: 'Role nao permitida pra essa rota'});

        }

        console.log(`Role ${req.user.role} liberada para a rota`);
        return next();

    }

}


// rota publica
app.get('/health', (req,res)=> {
    return res.json({
        status: 'UP',
        uptime: process.uptime(),
        timestamp: Date.now(),
        ambiente: process.env.NODE_ENV || 'Não especificado'
    });
});




app.post('/login',(req,res)=>{

    const {email,senha} = req.body;

    if (!email || !senha){
        return res.status(400).json({erro: 'Email e Senha são obrigatórios'});
    }

    const usuario = buscarUsuarioPorCredenciais(email,senha);

    if (!usuario){
        return res.status(401).json({erro: 'Credenciais inválidas'});
    }

    //AGORA PODEMOS EMITIR O TOKEN
    const token = gerarToken(usuario);

    console.log(`LOGIN REALIZADO: TOKEN EMITIDO PARA ${usuario.nome} Role: ${usuario.role}`);

    return res.json ({
        mensagem: 'Login realizado com Sucesso',
        token
    });
    
});

//eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpZCI6MSwibm9tZSI6IlNpbGFzIiwicm9sZSI6ImFsdW5vIiwiaWF0IjoxNzcyMDYyMDQ1LCJleHAiOjE3NzIwNjU2NDV9.y3VnIxqgQSqhZz5uDJBS6w4cofZJVui78hqJqMGG6Fw

app.get('/perfil', authMiddleware, (req,res)=>{

    return res.json({
        mensagem: 'Rota Perfil Acessada com Sucesso',
        usuario: req.user
    });
});



app.get('/painel-professor', authMiddleware, authorizeRoles('professor, admin'), (req,res)=>{

    return res.json({
        mensagem: `Acesso autorizado para o ${req.user.nome}`,
        dados: {
            turma: 'Javascript BackEnd',
            numeroDeAlunos: 12
        }
    });
});


app.get('/boletim', authMiddleware, authorizeRoles('admin','professor','aluno'), (req, res) => {


    if (req.user.role === 'aluno'){
        return res.json ({
            mensagem: `Boletim acessado por ${req.user.nome}`,
            notas: [
                {materia: 'Algoritmo', nota: 7},
                {materia: 'Banco de dados', nota: 8}

            ],
            aviso: 'Notas do Modulo'
        });

    } else if(req.user.role === 'professor'){
        return res.json ({
            mensagem: `Notas da turma acessada por ${req.user.nome}`,
            alunos: [
                {nome: 'Joaquima', notafinal: 10},
                {nome: 'Pedro', notafinal: 8}

            ],
            aviso: 'Notas dos Alunos da Turma X'
        });
    } else {
        return res.json({
            mensagem: 'PAINEL DO ADMINISTRADOR'
        });
    }
    
});

//"iat": 1772062045,
// "exp": 1772065645

app.post('/debug-echo', (req,res)=>{
    return res.json({
        recebido: req.body,
        headers: req.headers,
        mensagem: 'Debug Ativo'
    });
});


app.use((req,res)=> {
    return res.status(404).json({erro: 'PAGE NOT FOUND / ROTA NAO ENCONTRADA'});
})



app.listen(PORT, ()=>{
    console.log(`Servidor rodando na porta ${PORT}`);
});

