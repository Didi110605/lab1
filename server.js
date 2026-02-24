const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(express.json());

// Временно пустой массив пользователей
let users = [];

const JWT_SECRET = 'simple-secret-key';

const loginLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 3,
    message: { error: 'Too many attempts' }
});

function authenticate(req, res, next) {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'No token' });

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const user = users.find(u => u.id === decoded.userId);
        
        if (!user || user.activeToken !== token) {
            return res.status(401).json({ error: 'Invalid session' });
        }

        req.user = user;
        next();
    } catch {
        res.status(401).json({ error: 'Invalid token' });
    }
}

function authorize(...roles) {
    return (req, res, next) => {
        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: 'Forbidden' });
        }
        next();
    };
}

app.post('/register', async (req, res) => {
    const { username, password, role = 'user' } = req.body;
    
    if (users.find(u => u.username === username)) {
        return res.status(400).json({ error: 'User exists' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    
    const newUser = {
        id: users.length + 1,
        username,
        passwordHash,
        role,
        lastLogin: null,
        activeToken: null,
        loginAttempts: 0,
        lockedUntil: null
    };
    
    users.push(newUser);

    console.log('User registered:', username);
    res.json({ message: 'User created', user: { id: newUser.id, username, role } });
});

app.post('/login', loginLimiter, async (req, res) => {
    const { username, password } = req.body;
    
    console.log('Login attempt:', username);
    
    const user = users.find(u => u.username === username);
    
    if (!user) {
        console.log('Failed login - user not found:', username);
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    if (user.lockedUntil && new Date(user.lockedUntil) > new Date()) {
        console.log('Login attempt - account locked:', username);
        return res.status(429).json({ error: 'Account locked' });
    }

    const valid = await bcrypt.compare(password, user.passwordHash);
    
    if (!valid) {
        const attempts = (user.loginAttempts || 0) + 1;
        const lockedUntil = attempts >= 3 ? new Date(Date.now() + 60000) : null;
        
        const index = users.findIndex(u => u.id === user.id);
        users[index].loginAttempts = attempts;
        users[index].lockedUntil = lockedUntil;
        
        console.log('Failed login - wrong password:', username, 'attempt:', attempts);
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    const index = users.findIndex(u => u.id === user.id);
    users[index].loginAttempts = 0;
    users[index].lockedUntil = null;
    users[index].lastLogin = new Date();

    const token = jwt.sign(
        { userId: user.id, role: user.role },
        JWT_SECRET,
        { expiresIn: '15m' }
    );

    users[index].activeToken = token;

    console.log('Successful login:', username, 'role:', user.role);
    
    res.json({ 
        token, 
        user: { 
            id: user.id, 
            username: user.username,
            role: user.role 
        } 
    });
});

app.post('/logout', authenticate, (req, res) => {
    const index = users.findIndex(u => u.id === req.user.id);
    users[index].activeToken = null;
    
    console.log('User logged out:', req.user.username);
    res.json({ message: 'Logged out' });
});

app.get('/profile', authenticate, (req, res) => {
    res.json({
        user: {
            id: req.user.id,
            username: req.user.username,
            role: req.user.role
        }
    });
});

app.get('/moderator', authenticate, authorize('moderator', 'admin'), (req, res) => {
    res.json({ message: 'Moderator panel' });
});

app.get('/admin', authenticate, authorize('admin'), (req, res) => {
    res.json({ message: 'Admin panel' });
});

app.get('/users', authenticate, authorize('admin'), (req, res) => {
    const safeUsers = users.map(u => ({
        id: u.id,
        username: u.username,
        role: u.role,
        lastLogin: u.lastLogin
    }));
    res.json({ users: safeUsers });
});

// ===== СОЗДАНИЕ ТЕСТОВЫХ ПОЛЬЗОВАТЕЛЕЙ ПРИ ЗАПУСКЕ =====
async function createTestUsers() {
    users = []; // Очищаем массив
    
    // Создаем админа
    const adminHash = await bcrypt.hash('admin123', 10);
    users.push({
        id: 1,
        username: 'admin',
        passwordHash: adminHash,
        role: 'admin',
        lastLogin: null,
        activeToken: null,
        loginAttempts: 0,
        lockedUntil: null
    });
    
    // Создаем модератора
    const modHash = await bcrypt.hash('mod123', 10);
    users.push({
        id: 2,
        username: 'moderator',
        passwordHash: modHash,
        role: 'moderator',
        lastLogin: null,
        activeToken: null,
        loginAttempts: 0,
        lockedUntil: null
    });
    
    // Создаем обычного пользователя
    const userHash = await bcrypt.hash('user123', 10);
    users.push({
        id: 3,
        username: 'user',
        passwordHash: userHash,
        role: 'user',
        lastLogin: null,
        activeToken: null,
        loginAttempts: 0,
        lockedUntil: null
    });
    
    console.log('Test users created:');
    console.log('  admin / admin123');
    console.log('  moderator / mod123');
    console.log('  user / user123');
}

// ===== ЗАПУСК СЕРВЕРА =====
const PORT = 3000;

createTestUsers().then(() => {
    app.listen(PORT, () => {
        console.log(`\n Server running on port ${PORT}`);
        console.log('Test users are ready!\n');
    });
});