const express = require('express');
const { 
    obtenerTareas, 
    guardarTareas, 
    obtenerUsuarios, 
    guardarUsuarios 
} = require('./manejadorDeArchivos');
const { 
    generarToken, 
    verificarToken, 
    encriptarPassword, 
    compararPassword 
} = require('./autenticacion');
const { 
    validarTarea, 
    validarRegistro, 
    validarLogin 
} = require('./validacion');

const app = express();
const PORT = 3000;

app.use(express.json());

app.get('/', (req, res) => {
    res.json({ 
        mensaje: 'API de Tareas - Bienvenido',
        rutas: {
            'POST /register': 'Registrar nuevo usuario',
            'POST /login': 'Iniciar sesión',
            'GET /tareas': 'Obtener todas las tareas (requiere autenticación)',
            'POST /tareas': 'Crear nueva tarea (requiere autenticación)',
            'PUT /tareas/:id': 'Actualizar tarea (requiere autenticación)',
            'DELETE /tareas/:id': 'Eliminar tarea (requiere autenticación)'
        }
    });
});

app.post('/register', validarRegistro, async (req, res, next) => {
    try {
        const { nombre, email, password } = req.body;
        
        const usuarios = await obtenerUsuarios();
        
        const usuarioExistente = usuarios.find(u => u.email === email);
        if (usuarioExistente) {
            return res.status(400).json({ 
                error: 'El email ya está registrado' 
            });
        }
        
        const passwordEncriptado = await encriptarPassword(password);
        
        const nuevoUsuario = {
            id: usuarios.length + 1,
            nombre,
            email,
            password: passwordEncriptado,
            fechaRegistro: new Date().toISOString()
        };
        
        usuarios.push(nuevoUsuario);
        await guardarUsuarios(usuarios);
        
        const token = generarToken(nuevoUsuario);
        
        res.status(201).json({
            mensaje: 'Usuario registrado exitosamente',
            usuario: {
                id: nuevoUsuario.id,
                nombre: nuevoUsuario.nombre,
                email: nuevoUsuario.email
            },
            token
        });
        
    } catch (error) {
        next(error);
    }
});

app.post('/login', validarLogin, async (req, res, next) => {
    try {
        const { email, password } = req.body;
        
        const usuarios = await obtenerUsuarios();
        
        const usuario = usuarios.find(u => u.email === email);
        if (!usuario) {
            return res.status(401).json({ 
                error: 'Credenciales inválidas' 
            });
        }
        
        const passwordValido = await compararPassword(password, usuario.password);
        if (!passwordValido) {
            return res.status(401).json({ 
                error: 'Credenciales inválidas' 
            });
        }
        
        const token = generarToken(usuario);
        
        res.json({
            mensaje: 'Login exitoso',
            usuario: {
                id: usuario.id,
                nombre: usuario.nombre,
                email: usuario.email
            },
            token
        });
        
    } catch (error) {
        next(error);
    }
});

app.get('/tareas', verificarToken, async (req, res, next) => {
    try {
        const tareas = await obtenerTareas();
        res.json({
            total: tareas.length,
            tareas
        });
    } catch (error) {
        next(error);
    }
});

app.post('/tareas', verificarToken, validarTarea, async (req, res, next) => {
    try {
        const { titulo, descripcion } = req.body;
        const tareas = await obtenerTareas();
        
        const nuevaTarea = {
            id: tareas.length + 1,
            titulo: titulo.trim(),
            descripcion: descripcion.trim(),
            completada: false,
            fechaCreacion: new Date().toISOString(),
            usuarioId: req.usuario.id
        };
        
        tareas.push(nuevaTarea);
        await guardarTareas(tareas);
        
        res.status(201).json({
            mensaje: 'Tarea creada exitosamente',
            tarea: nuevaTarea
        });
        
    } catch (error) {
        next(error);
    }
});

app.put('/tareas/:id', verificarToken, validarTarea, async (req, res, next) => {
    try {
        const { id } = req.params;
        const { titulo, descripcion, completada } = req.body;
        
        const tareas = await obtenerTareas();
        const indice = tareas.findIndex(t => t.id === parseInt(id));
        
        if (indice === -1) {
            return res.status(404).json({ 
                error: 'Tarea no encontrada' 
            });
        }
        
        tareas[indice] = {
            ...tareas[indice],
            titulo: titulo.trim(),
            descripcion: descripcion.trim(),
            completada: completada !== undefined ? completada : tareas[indice].completada,
            fechaActualizacion: new Date().toISOString()
        };
        
        await guardarTareas(tareas);
        
        res.json({
            mensaje: 'Tarea actualizada exitosamente',
            tarea: tareas[indice]
        });
        
    } catch (error) {
        next(error);
    }
});

app.delete('/tareas/:id', verificarToken, async (req, res, next) => {
    try {
        const { id } = req.params;
        
        const tareas = await obtenerTareas();
        const indice = tareas.findIndex(t => t.id === parseInt(id));
        
        if (indice === -1) {
            return res.status(404).json({ 
                error: 'Tarea no encontrada' 
            });
        }
        
        const tareaEliminada = tareas.splice(indice, 1)[0];
        await guardarTareas(tareas);
        
        res.json({
            mensaje: 'Tarea eliminada exitosamente',
            tarea: tareaEliminada
        });
        
    } catch (error) {
        next(error);
    }
});

app.use((req, res, next) => {
    const error = new Error('Ruta no encontrada');
    error.status = 404;
    next(error);
});

app.use((err, req, res, next) => {
    console.error('Error capturado:', err.message);
    console.error('Stack:', err.stack);
    
    const statusCode = err.status || 500;
    
    res.status(statusCode).json({
        error: {
            mensaje: err.message || 'Error interno del servidor',
            status: statusCode,
            ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
        }
    });
});

app.listen(PORT, () => {
    console.log(`Servidor corriendo en el puerto ${PORT}`);
});