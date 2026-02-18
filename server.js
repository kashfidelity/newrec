const express = require('express');
const session = require('express-session');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static('public'));

// Session configuration
app.use(session({
    secret: process.env.SESSION_SECRET || 'fidelity-talent-secret-key-2026',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false,
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
    }
}));

// Passport configuration
app.use(passport.initialize());
app.use(passport.session());

// Database setup - Vercel compatible
let db;
function initDatabase() {
    const dbPath = process.env.NODE_ENV === 'production' ? '/tmp/fidelity_talent.db' : './fidelity_talent.db';
    db = new sqlite3.Database(dbPath, (err) => {
        if (err) {
            console.error('Database connection error:', err);
        } else {
            console.log('🔥 Database connected successfully');
            createTables();
        }
    });
}

function createTables() {
    // Users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_login DATETIME,
        active INTEGER DEFAULT 1
    )`, (err) => {
        if (!err) {
            // Targets table
            db.run(`CREATE TABLE IF NOT EXISTS targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                instagram TEXT,
                followers INTEGER,
                current_agency TEXT,
                location TEXT,
                content_type TEXT,
                estimated_revenue INTEGER,
                notes TEXT,
                status TEXT DEFAULT 'new',
                contacted_by INTEGER,
                contact_date DATETIME,
                response_status TEXT,
                celebrity_angle TEXT,
                created_by INTEGER,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (contacted_by) REFERENCES users (id),
                FOREIGN KEY (created_by) REFERENCES users (id)
            )`, (err) => {
                if (!err) {
                    // Activity log table
                    db.run(`CREATE TABLE IF NOT EXISTS activity_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        action TEXT,
                        target_id INTEGER,
                        details TEXT,
                        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (user_id) REFERENCES users (id),
                        FOREIGN KEY (target_id) REFERENCES targets (id)
                    )`, (err) => {
                        if (!err) {
                            createDefaultAdmin();
                        }
                    });
                }
            });
        }
    });
}

// Create default admin user
async function createDefaultAdmin() {
    db.get("SELECT COUNT(*) as count FROM users WHERE role = 'admin'", async (err, row) => {
        if (!err && row && row.count === 0) {
            try {
                const hashedPassword = await bcrypt.hash('FidelityAdmin2026!', 10);
                db.run(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    ['admin', hashedPassword, 'admin'],
                    function(err) {
                        if (err) {
                            console.error('Error creating admin user:', err);
                        } else {
                            console.log('🔐 Default admin user created');
                            console.log('Username: admin');
                            console.log('Password: FidelityAdmin2026!');
                        }
                    }
                );
            } catch (error) {
                console.error('Error hashing password:', error);
            }
        }
    });
}

// Passport LocalStrategy
passport.use(new LocalStrategy(
    async (username, password, done) => {
        try {
            db.get("SELECT * FROM users WHERE username = ? AND active = 1", [username], async (err, user) => {
                if (err) return done(err);
                if (!user) return done(null, false, { message: 'Invalid credentials' });
                
                const isValid = await bcrypt.compare(password, user.password_hash);
                if (!isValid) return done(null, false, { message: 'Invalid credentials' });
                
                // Update last login
                db.run("UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", [user.id]);
                
                return done(null, user);
            });
        } catch (error) {
            return done(error);
        }
    }
));

passport.serializeUser((user, done) => {
    done(null, user.id);
});

passport.deserializeUser((id, done) => {
    db.get("SELECT * FROM users WHERE id = ?", [id], (err, user) => {
        done(err, user);
    });
});

// Authentication middleware
function ensureAuthenticated(req, res, next) {
    if (req.isAuthenticated()) {
        return next();
    }
    res.redirect('/login');
}

function ensureAdmin(req, res, next) {
    if (req.isAuthenticated() && req.user.role === 'admin') {
        return next();
    }
    res.status(403).json({ error: 'Admin access required' });
}

// Routes
app.get('/', (req, res) => {
    if (req.isAuthenticated()) {
        res.sendFile(path.join(__dirname, 'public', 'app.html'));
    } else {
        res.redirect('/login');
    }
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.post('/login', passport.authenticate('local', {
    successRedirect: '/',
    failureRedirect: '/login',
    failureFlash: false
}));

app.post('/logout', (req, res) => {
    req.logout((err) => {
        if (err) return next(err);
        res.redirect('/login');
    });
});

// API Routes
app.get('/api/user', ensureAuthenticated, (req, res) => {
    res.json({
        id: req.user.id,
        username: req.user.username,
        role: req.user.role
    });
});

app.get('/api/targets', ensureAuthenticated, (req, res) => {
    db.all(`
        SELECT t.*, u1.username as created_by_name, u2.username as contacted_by_name
        FROM targets t
        LEFT JOIN users u1 ON t.created_by = u1.id
        LEFT JOIN users u2 ON t.contacted_by = u2.id
        ORDER BY t.created_at DESC
    `, (err, rows) => {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            res.json(rows);
        }
    });
});

app.post('/api/targets', ensureAuthenticated, (req, res) => {
    const { name, instagram, followers, current_agency, location, content_type, estimated_revenue, notes, celebrity_angle } = req.body;
    
    db.run(`
        INSERT INTO targets (name, instagram, followers, current_agency, location, content_type, estimated_revenue, notes, celebrity_angle, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `, [name, instagram, followers, current_agency, location, content_type, estimated_revenue, notes, celebrity_angle, req.user.id], function(err) {
        if (err) {
            res.status(500).json({ error: err.message });
        } else {
            // Log activity
            db.run("INSERT INTO activity_log (user_id, action, target_id, details) VALUES (?, ?, ?, ?)",
                [req.user.id, 'CREATE_TARGET', this.lastID, `Created target: ${name}`]);
            
            res.json({ id: this.lastID, message: 'Target added successfully' });
        }
    });
});

// Initialize database and start server
initDatabase();

// For Vercel, export the app
if (process.env.NODE_ENV === 'production') {
    module.exports = app;
} else {
    app.listen(PORT, () => {
        console.log(`🚀 Fidelity Talent Platform running on port ${PORT}`);
        console.log(`🔐 Admin login: http://localhost:${PORT}/login`);
        console.log(`📊 Main app: http://localhost:${PORT}/`);
    });
}