import os
import random
import sqlite3
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.urandom(24)

DB_PATH = os.path.join(os.path.dirname(__file__), 'database.db')

ADMIN_USERNAME = 'admin'
ADMIN_PASSWORD = generate_password_hash('admin123', method='pbkdf2:sha256')


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pendente',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()


# ─── DECORATORS ──────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def approved_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        if not user or user['status'] != 'aprovado':
            return redirect(url_for('pending'))
        return f(*args, **kwargs)
    return decorated


def drk_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'drk_user_id' not in session:
            return redirect(url_for('drk_login'))
        return f(*args, **kwargs)
    return decorated


def drk_approved_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'drk_user_id' not in session:
            return redirect(url_for('drk_login'))
        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE id = ?', (session['drk_user_id'],)).fetchone()
        if not user or user['status'] != 'aprovado':
            return redirect(url_for('drk_pending'))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('is_admin'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated


# ─── MAIN APP ─────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not email or not password:
            return render_template('register.html', error='Preenche todos os campos.')
        if len(password) < 6:
            return render_template('register.html', error='A password deve ter pelo menos 6 caracteres.')

        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        try:
            with get_db() as conn:
                conn.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                             (username, email, hashed))
                conn.commit()
        except sqlite3.IntegrityError:
            return render_template('register.html', error='Username ou email já existente.')

        return render_template('register.html', success=True)

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

        if not user or not check_password_hash(user['password'], password):
            return render_template('login.html', error='Credenciais inválidas.')
        if user['status'] == 'rejeitado':
            return render_template('login.html', error='A tua conta foi rejeitada.')

        session['user_id']  = user['id']
        session['username'] = user['username']
        session['status']   = user['status']

        if user['status'] == 'pendente':
            return redirect(url_for('pending'))
        return redirect(url_for('dashboard'))

    return render_template('login.html')


@app.route('/pending')
@login_required
def pending():
    return render_template('pending.html', username=session.get('username'))


@app.route('/dashboard')
@approved_required
def dashboard():
    return render_template('dashboard.html', username=session.get('username'))


@app.route('/gerar_sinal', methods=['POST'])
@approved_required
def gerar_sinal():
    cor   = random.choice(['azul', 'vermelho'])
    tempo = random.randint(10, 20)
    return jsonify({'cor': cor, 'tempo': tempo})


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ─── DRK SLUG ─────────────────────────────────────────────────────────────────

@app.route('/drk')
def slug_drk():
    if 'drk_user_id' in session:
        return redirect(url_for('drk_dashboard'))
    return redirect(url_for('drk_login'))


@app.route('/drk/register', methods=['GET', 'POST'])
def drk_register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not email or not password:
            return render_template('drk/register.html', error='Preenche todos os campos.')
        if len(password) < 6:
            return render_template('drk/register.html', error='A password deve ter pelo menos 6 caracteres.')

        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        try:
            with get_db() as conn:
                conn.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                             (username, email, hashed))
                conn.commit()
        except sqlite3.IntegrityError:
            return render_template('drk/register.html', error='Username ou email já existente.')

        return render_template('drk/register.html', success=True)

    return render_template('drk/register.html')


@app.route('/drk/login', methods=['GET', 'POST'])
def drk_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()

        if not user or not check_password_hash(user['password'], password):
            return render_template('drk/login.html', error='Credenciais inválidas.')
        if user['status'] == 'rejeitado':
            return render_template('drk/login.html', error='A tua conta foi rejeitada.')

        session['drk_user_id'] = user['id']
        session['drk_username'] = user['username']

        if user['status'] == 'pendente':
            return redirect(url_for('drk_pending'))
        return redirect(url_for('drk_dashboard'))

    return render_template('drk/login.html')


@app.route('/drk/pending')
@drk_login_required
def drk_pending():
    return render_template('drk/pending.html', username=session.get('drk_username'))


@app.route('/drk/dashboard')
@drk_approved_required
def drk_dashboard():
    return render_template('drk/dashboard.html', username=session.get('drk_username'))


@app.route('/drk/gerar_sinal', methods=['POST'])
@drk_approved_required
def drk_gerar_sinal():
    cor   = random.choice(['azul', 'vermelho'])
    tempo = random.randint(10, 20)
    return jsonify({'cor': cor, 'tempo': tempo})


@app.route('/drk/sobre')
def drk_sobre():
    return render_template('drk/sobre.html')


@app.route('/drk/logout')
def drk_logout():
    session.pop('drk_user_id', None)
    session.pop('drk_username', None)
    return redirect(url_for('drk_login'))


# ─── LUCAS SLUG ───────────────────────────────────────────────────────────────

def lucas_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'lucas_user_id' not in session:
            return redirect(url_for('lucas_login'))
        return f(*args, **kwargs)
    return decorated


def lucas_approved_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'lucas_user_id' not in session:
            return redirect(url_for('lucas_login'))
        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE id = ?', (session['lucas_user_id'],)).fetchone()
        if not user or user['status'] != 'aprovado':
            return redirect(url_for('lucas_pending'))
        return f(*args, **kwargs)
    return decorated


@app.route('/lucas')
def slug_lucas():
    if 'lucas_user_id' in session:
        return redirect(url_for('lucas_dashboard'))
    return redirect(url_for('lucas_login'))


@app.route('/lucas/login', methods=['GET', 'POST'])
def lucas_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if not user or not check_password_hash(user['password'], password):
            return render_template('lucas/login.html', error='Credenciais inválidas.')
        if user['status'] == 'rejeitado':
            return render_template('lucas/login.html', error='A tua conta foi rejeitada.')
        session['lucas_user_id'] = user['id']
        session['lucas_username'] = user['username']
        if user['status'] == 'pendente':
            return redirect(url_for('lucas_pending'))
        return redirect(url_for('lucas_dashboard'))
    return render_template('lucas/login.html')


@app.route('/lucas/register', methods=['GET', 'POST'])
def lucas_register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        if not username or not email or not password:
            return render_template('lucas/register.html', error='Preenche todos os campos.')
        if len(password) < 6:
            return render_template('lucas/register.html', error='A password deve ter pelo menos 6 caracteres.')
        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        try:
            with get_db() as conn:
                conn.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                             (username, email, hashed))
                conn.commit()
        except sqlite3.IntegrityError:
            return render_template('lucas/register.html', error='Username ou email já existente.')
        return render_template('lucas/register.html', success=True)
    return render_template('lucas/register.html')


@app.route('/lucas/pending')
@lucas_login_required
def lucas_pending():
    return render_template('lucas/pending.html', username=session.get('lucas_username'))


@app.route('/lucas/dashboard')
@lucas_approved_required
def lucas_dashboard():
    return render_template('lucas/dashboard.html', username=session.get('lucas_username'))


@app.route('/lucas/gerar_sinal', methods=['POST'])
@lucas_approved_required
def lucas_gerar_sinal():
    cor   = random.choice(['azul', 'vermelho'])
    tempo = random.randint(10, 20)
    return jsonify({'cor': cor, 'tempo': tempo})


@app.route('/lucas/sobre')
def lucas_sobre():
    return render_template('lucas/sobre.html')


@app.route('/lucas/logout')
def lucas_logout():
    session.pop('lucas_user_id', None)
    session.pop('lucas_username', None)
    return redirect(url_for('lucas_login'))


# ─── BACBO-APP SLUG ───────────────────────────────────────────────────────────

def bacbo_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'bacbo_user_id' not in session:
            return redirect(url_for('bacbo_login'))
        return f(*args, **kwargs)
    return decorated


def bacbo_approved_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'bacbo_user_id' not in session:
            return redirect(url_for('bacbo_login'))
        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE id = ?', (session['bacbo_user_id'],)).fetchone()
        if not user or user['status'] != 'aprovado':
            return redirect(url_for('bacbo_pending'))
        return f(*args, **kwargs)
    return decorated


@app.route('/bacbo-app')
def slug_bacbo():
    if 'bacbo_user_id' in session:
        return redirect(url_for('bacbo_dashboard'))
    return redirect(url_for('bacbo_login'))


@app.route('/bacbo-app/login', methods=['GET', 'POST'])
def bacbo_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        with get_db() as conn:
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if not user or not check_password_hash(user['password'], password):
            return render_template('bacbo-app/login.html', error='Credenciais inválidas.')
        if user['status'] == 'rejeitado':
            return render_template('bacbo-app/login.html', error='A tua conta foi rejeitada.')
        session['bacbo_user_id'] = user['id']
        session['bacbo_username'] = user['username']
        if user['status'] == 'pendente':
            return redirect(url_for('bacbo_pending'))
        return redirect(url_for('bacbo_dashboard'))
    return render_template('bacbo-app/login.html')


@app.route('/bacbo-app/register', methods=['GET', 'POST'])
def bacbo_register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        if not username or not email or not password:
            return render_template('bacbo-app/register.html', error='Preenche todos os campos.')
        if len(password) < 6:
            return render_template('bacbo-app/register.html', error='A password deve ter pelo menos 6 caracteres.')
        hashed = generate_password_hash(password, method='pbkdf2:sha256')
        try:
            with get_db() as conn:
                conn.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                             (username, email, hashed))
                conn.commit()
        except sqlite3.IntegrityError:
            return render_template('bacbo-app/register.html', error='Username ou email já existente.')
        return render_template('bacbo-app/register.html', success=True)
    return render_template('bacbo-app/register.html')


@app.route('/bacbo-app/pending')
@bacbo_login_required
def bacbo_pending():
    return render_template('bacbo-app/pending.html', username=session.get('bacbo_username'))


@app.route('/bacbo-app/dashboard')
@bacbo_approved_required
def bacbo_dashboard():
    return render_template('bacbo-app/dashboard.html', username=session.get('bacbo_username'))


@app.route('/bacbo-app/gerar_sinal', methods=['POST'])
@bacbo_approved_required
def bacbo_gerar_sinal():
    resultado = random.choices(
        ['player', 'banker', 'tie'],
        weights=[46, 46, 8]
    )[0]
    tempo = random.randint(10, 20)
    return jsonify({'resultado': resultado, 'tempo': tempo})


@app.route('/bacbo-app/logout')
def bacbo_logout():
    session.pop('bacbo_user_id', None)
    session.pop('bacbo_username', None)
    return redirect(url_for('bacbo_login'))


# ─── ADMIN ────────────────────────────────────────────────────────────────────

@app.route('/admin', methods=['GET', 'POST'])
def admin_login():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD, password):
            session['is_admin'] = True
            return redirect(url_for('admin_panel'))

        return render_template('admin_login.html', error='Credenciais inválidas.')

    return render_template('admin_login.html')


@app.route('/admin/panel')
@admin_required
def admin_panel():
    with get_db() as conn:
        users = conn.execute('SELECT * FROM users ORDER BY created_at DESC').fetchall()
    return render_template('admin.html', users=users)


@app.route('/admin/action', methods=['POST'])
@admin_required
def admin_action():
    user_id = request.form.get('user_id')
    action  = request.form.get('action')

    if action in ('aprovado', 'rejeitado', 'pendente'):
        with get_db() as conn:
            conn.execute('UPDATE users SET status = ? WHERE id = ?', (action, user_id))
            conn.commit()

    return redirect(url_for('admin_panel'))


@app.route('/admin/logout')
def admin_logout():
    session.pop('is_admin', None)
    return redirect(url_for('admin_login'))


if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 8080))
    app.run(debug=False, host='0.0.0.0', port=port)
