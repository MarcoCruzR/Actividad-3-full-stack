const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const CLAVE_SECRETA = 'mi_clave_secreta_super_segura_2024';

function generarToken(usuario) {
    const payload = {
        id: usuario.id,
        email: usuario.email
    };
    return jwt.sign(payload, CLAVE_SECRETA, { expiresIn: '24h' });
}

function verificarToken(req, res, next) {
    const encabezadoAuth = req.headers['authorization'];
    
    if (!encabezadoAuth) {
        return res.status(401).json({ 
            error: 'Acceso denegado. No se proporcionó token de autenticación' 
        });
    }

    const token = encabezadoAuth.startsWith('Bearer ') 
        ? encabezadoAuth.slice(7) 
        : encabezadoAuth;

    try {
        const decodificado = jwt.verify(token, CLAVE_SECRETA);
        req.usuario = decodificado;
        next();
    } catch (error) {
        return res.status(403).json({ 
            error: 'Token inválido o expirado' 
        });
    }
}

async function encriptarPassword(password) {
    const salt = await bcrypt.genSalt(10);
    return await bcrypt.hash(password, salt);
}

async function compararPassword(password, passwordEncriptado) {
    return await bcrypt.compare(password, passwordEncriptado);
}

module.exports = {
    generarToken,
    verificarToken,
    encriptarPassword,
    compararPassword,
    CLAVE_SECRETA
};