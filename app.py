from flask import Flask, render_template, request, redirect, url_for, flash, session, g
import sqlite3
from pathlib import Path
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "super_secure_key_for_wcrms"  # keep strong in production

DB_PATH = Path(__file__).parent / "wcrms.db"


# --- Initialize Database ---
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # Waste Collection Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS collections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        location TEXT NOT NULL,
        waste_type TEXT NOT NULL,
        collector_name TEXT NOT NULL,
        collection_date TEXT NOT NULL,
        status TEXT NOT NULL
    )
    """)

    # Users Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    )
    """)
    conn.commit()
    conn.close()


init_db()


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# --- Authentication Logic ---
def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            flash('Please log in to continue.', 'warning')
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped_view


@app.before_request
def load_logged_in_user():
    user_id = session.get('user_id')
    if user_id is None:
        g.user = None
    else:
        conn = get_db_connection()
        g.user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        conn.close()


# --- Authentication Routes ---
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        error = None

        if not username:
            error = 'Username is required.'
        elif not password:
            error = 'Password is required.'

        conn = get_db_connection()
        if conn.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone() is not None:
            error = f"User {username} already exists."

        if error is None:
            password_hash = generate_password_hash(password)
            conn.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)',
                         (username, password_hash))
            conn.commit()
            conn.close()
            flash('Registration successful. Please log in.', 'success')
            return redirect(url_for('login'))

        conn.close()
        flash(error, 'error')

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        error = None

        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        conn.close()

        if user is None or not check_password_hash(user['password_hash'], password):
            error = 'Invalid username or password.'

        if error is None:
            session.clear()
            session['user_id'] = user['id']
            flash(f'Welcome, {user["username"]}!', 'success')
            return redirect(url_for('index'))

        flash(error, 'error')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# --- CRUD for Waste Collections ---
@app.route('/')
@login_required
def index():
    conn = get_db_connection()
    collections = conn.execute('SELECT * FROM collections ORDER BY id DESC').fetchall()
    conn.close()
    return render_template('index.html', collections=collections)


@app.route('/add', methods=['GET', 'POST'])
@login_required
def add():
    if request.method == 'POST':
        location = request.form['location']
        waste_type = request.form['waste_type']
        collector_name = request.form['collector_name']
        collection_date = request.form['collection_date']
        status = request.form['status']

        if not (location and waste_type and collector_name and collection_date and status):
            flash('Please fill in all fields!', 'error')
            return redirect(url_for('add'))

        conn = get_db_connection()
        conn.execute(
            'INSERT INTO collections (location, waste_type, collector_name, collection_date, status) VALUES (?, ?, ?, ?, ?)',
            (location, waste_type, collector_name, collection_date, status)
        )
        conn.commit()
        conn.close()
        flash('Waste collection record added successfully!', 'success')
        return redirect(url_for('index'))

    return render_template('add.html')


@app.route('/edit/<int:id>', methods=['GET', 'POST'])
@login_required
def edit(id):
    conn = get_db_connection()
    collection = conn.execute('SELECT * FROM collections WHERE id = ?', (id,)).fetchone()
    conn.close()

    if not collection:
        flash('Record not found!', 'error')
        return redirect(url_for('index'))

    if request.method == 'POST':
        location = request.form['location']
        waste_type = request.form['waste_type']
        collector_name = request.form['collector_name']
        collection_date = request.form['collection_date']
        status = request.form['status']

        if not (location and waste_type and collector_name and collection_date and status):
            flash('Please fill in all fields!', 'error')
            return redirect(url_for('edit', id=id))

        conn = get_db_connection()
        conn.execute('UPDATE collections SET location=?, waste_type=?, collector_name=?, collection_date=?, status=? WHERE id=?',
                     (location, waste_type, collector_name, collection_date, status, id))
        conn.commit()
        conn.close()
        flash('Record updated successfully!', 'success')
        return redirect(url_for('index'))

    return render_template('edit.html', collection=collection)


@app.route('/delete/<int:id>', methods=['POST'])
@login_required
def delete(id):
    conn = get_db_connection()
    conn.execute('DELETE FROM collections WHERE id = ?', (id,))
    conn.commit()
    conn.close()
    flash('Record deleted successfully!', 'success')
    return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(debug=True)