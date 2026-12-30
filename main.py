from fastapi import FastAPI, Request, Form
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

import os
import sqlite3
from datetime import date, timedelta
import hashlib
import secrets

app = FastAPI()

# Session configuration
app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ.get("SECRET_KEY") or secrets.token_hex(32)
)

# Static files
app.mount("/static", StaticFiles(directory="static"), name="static")
app.mount("/images", StaticFiles(directory="images"), name="images")

templates = Jinja2Templates(directory="templates")


# ADMIN LOGIN (change the password before putting the site online)
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@texasfood.com").strip().lower()
# On Vercel there is no default password: set ADMIN_PASSWORD in the project settings
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or (
    secrets.token_hex(16) if os.environ.get("VERCEL") else "Admin@12345")


# STARTING MENU (name, price, Wikipedia photo)
SEED = [('Chicken Momo', 150, 'Momo (food)'), ('Chowmein', 180, 'Chow mein'), ('Chicken Burger', 220, 'Hamburger'), ('French Fries', 120, 'French fries'), ('Pizza', 350, 'Pizza'), ('Fried Rice', 200, 'Fried rice'), ('Biryani', 300, 'Biryani'), ('Fried Chicken', 320, 'Fried chicken'), ('Sandwich', 160, 'Sandwich'), ('Samosa', 60, 'Samosa'), ('Milkshake', 140, 'Milkshake'), ('Cold Drink', 60, 'Soft drink')]


# DATABASE CONNECTION
def get_db():
    # Vercel can only write to /tmp, and data there is temporary
    conn = sqlite3.connect("/tmp/users.db" if os.environ.get("VERCEL") else "users.db")
    conn.row_factory = sqlite3.Row
    return conn


# CREATE DATABASE TABLES
def create_tables():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            food_name TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            total_price REAL NOT NULL,
            order_date DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


create_tables()


def upgrade_db():
    conn = get_db()
    conn.execute("CREATE TABLE IF NOT EXISTS foods (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price REAL, image TEXT)")
    have = [c["name"] for c in conn.execute("PRAGMA table_info(orders)")]
    for col in ("address TEXT DEFAULT ''", "phone TEXT DEFAULT ''", "status TEXT DEFAULT 'Pending'", "token INTEGER"):
        if col.split()[0] not in have:
            conn.execute(f"ALTER TABLE orders ADD COLUMN {col}")
    conn.execute("""UPDATE orders SET token = (SELECT COUNT(*) FROM orders x
        WHERE date(x.order_date,'localtime') = date(orders.order_date,'localtime') AND x.id <= orders.id)
        WHERE token IS NULL""")
    if not conn.execute("SELECT 1 FROM foods").fetchone():
        conn.executemany("INSERT INTO foods (name, price, image) VALUES (?, ?, 'wiki:' || ?)", SEED)
    conn.commit()
    conn.close()


upgrade_db()


# PASSWORD HASHING
def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        200000
    ).hex()

    return f"{salt}${hashed}"


def verify_password(password, stored_hash):
    salt, saved_hash = stored_hash.split("$")

    new_hash = hash_password(password, salt)

    return secrets.compare_digest(
        new_hash.split("$")[1],
        saved_hash
    )


# CREATE THE ADMIN ACCOUNT
def create_admin():
    conn = get_db()
    conn.execute("""
        INSERT INTO users (full_name, email, phone, password_hash)
        VALUES ('Admin', ?, '-', ?)
        ON CONFLICT(email) DO UPDATE SET password_hash = excluded.password_hash
    """, (ADMIN_EMAIL, hash_password(ADMIN_PASSWORD)))
    conn.commit()
    conn.close()


create_admin()


def is_admin(request):
    conn = get_db()
    user = conn.execute("SELECT email FROM users WHERE id = ?",
                        (request.session.get("user_id"),)).fetchone()
    conn.close()
    return user is not None and user["email"] == ADMIN_EMAIL


# HOME PAGE
@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html"
    )


# SIGNUP PAGE
@app.get("/signup")
def signup_page(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="signup.html"
    )


# REGISTER USER
@app.post("/signup")
def signup(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    phone: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...)
):

    full_name = full_name.strip()
    email = email.strip().lower()
    phone = phone.strip()

    if not full_name or not email or not phone:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"error": "Please fill in all fields."}
        )

    if password != confirm_password:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"error": "Passwords do not match!"}
        )

    if len(password) < 6:
        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"error": "Password must contain at least 6 characters!"}
        )

    conn = get_db()

    try:
        conn.execute("""
            INSERT INTO users
            (full_name, email, phone, password_hash)
            VALUES (?, ?, ?, ?)
        """, (
            full_name,
            email,
            phone,
            hash_password(password)
        ))

        conn.commit()

    except sqlite3.IntegrityError:
        conn.close()

        return templates.TemplateResponse(
            request=request,
            name="signup.html",
            context={"error": "Email already registered!"}
        )

    conn.close()

    return RedirectResponse(
        url="/login?registered=1",
        status_code=303
    )


# LOGIN PAGE
@app.get("/login")
def login_page(request: Request):
    registered = request.query_params.get("registered")

    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"registered": registered}
    )


# LOGIN USER
@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...)
):

    email = email.strip().lower()

    conn = get_db()

    user = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()

    conn.close()

    if user and verify_password(password, user["password_hash"]):

        request.session.clear()
        request.session["user_id"] = user["id"]
        request.session["user_name"] = user["full_name"]

        return RedirectResponse(
            url="/dashboard",
            status_code=303
        )

    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": "Invalid email or password!"}
    )


# SIDEBAR PAGES
def get_orders(request):
    # Admin gets every order; other users get only their own
    # Token = the order's position among all orders placed that day
    conn = get_db()
    orders = conn.execute("""
        SELECT o.id, o.food_name, o.quantity, o.total_price, o.address, o.phone,
               o.status, o.token, u.full_name AS customer,
               datetime(o.order_date, 'localtime') AS order_date
        FROM orders o JOIN users u ON u.id = o.user_id
        WHERE ? OR o.user_id = ?
        ORDER BY o.id DESC
    """, (is_admin(request), request.session["user_id"])).fetchall()
    conn.close()
    return orders


def build_chart(orders, period):
    today = date.today()
    if period == "weekly":
        monday = today - timedelta(days=today.weekday())
        starts = [monday - timedelta(weeks=i) for i in range(7, -1, -1)]
        key = lambda d: d - timedelta(days=d.weekday())
        label = "%d %b"
    else:
        month = today.year * 12 + today.month - 1
        starts = [date((month - i) // 12, (month - i) % 12 + 1, 1) for i in range(5, -1, -1)]
        key = lambda d: d.replace(day=1)
        label = "%b %Y"

    bars = {s: {"label": s.strftime(label), "count": 0, "total": 0} for s in starts}
    for order in orders:
        bar = bars.get(key(date.fromisoformat(order["order_date"][:10])))
        if bar:
            bar["count"] += 1
            bar["total"] += order["total_price"]

    highest = max(b["count"] for b in bars.values()) or 1
    for bar in bars.values():
        bar["height"] = round(bar["count"] / highest * 70)
    return list(bars.values())


def render(request, name, **context):
    if "user_id" not in request.session:
        return RedirectResponse(url="/login", status_code=303)
    context.setdefault("orders", get_orders(request))
    context["is_admin"] = is_admin(request)
    return templates.TemplateResponse(request=request, name=name, context=context)


@app.get("/dashboard")
def dashboard(request: Request, period: str = "weekly"):
    if "user_id" not in request.session:
        return RedirectResponse(url="/login", status_code=303)
    period = "monthly" if period == "monthly" else "weekly"
    orders = [o for o in get_orders(request) if o["status"] != "Cancelled"]
    return render(request, "dashboard.html", orders=orders, period=period,
                  chart=build_chart(orders, period),
                  user_name=request.session["user_name"])


@app.get("/orders")
def orders_page(request: Request):
    return render(request, "orders.html")


def query(sql, args=()):
    conn = get_db()
    rows = conn.execute(sql, args).fetchall()
    conn.commit()
    conn.close()
    return rows


def go(url):
    return RedirectResponse(url=url, status_code=303)


def logged_in(request):
    return bool(query("SELECT 1 FROM users WHERE id = ?", (request.session.get("user_id"),)))


@app.get("/menu")
def menu_page(request: Request):
    return render(request, "menu.html", foods=query("SELECT * FROM foods ORDER BY name"))


@app.get("/tokens")
def tokens_page(request: Request):
    return render(request, "tokens.html")


@app.get("/users")
def users_page(request: Request):
    if "user_id" not in request.session:
        return RedirectResponse(url="/login", status_code=303)

    # Only the admin sees everyone; other users see their own details
    admin = is_admin(request)
    conn = get_db()
    users = conn.execute("""
        SELECT u.id, u.full_name, u.email, u.phone, COUNT(o.id) AS orders
        FROM users u LEFT JOIN orders o ON o.user_id = u.id
        WHERE ? OR u.id = ?
        GROUP BY u.id
    """, (admin, request.session["user_id"])).fetchall()
    conn.close()
    return render(request, "users.html", users=users)


# CHECKOUT AND ORDER
@app.post("/checkout")
def checkout(request: Request, food_id: int = Form(...), quantity: int = Form(...)):
    food = query("SELECT * FROM foods WHERE id = ?", (food_id,))
    if not logged_in(request) or is_admin(request) or not food or not 1 <= quantity <= 20:
        return go("/menu")
    user = query("SELECT phone FROM users WHERE id = ?", (request.session["user_id"],))[0]
    return render(request, "checkout.html", food=food[0], quantity=quantity,
                  total=food[0]["price"] * quantity, phone=user["phone"])


@app.post("/order")
def place_order(request: Request, food_id: int = Form(...), quantity: int = Form(...),
                address: str = Form(...), phone: str = Form(...)):
    food = query("SELECT * FROM foods WHERE id = ?", (food_id,))
    if not logged_in(request) or is_admin(request) or not food or not 1 <= quantity <= 20 or not address.strip():
        return go("/menu")
    query("""INSERT INTO orders (user_id, food_name, quantity, total_price, address, phone, token)
             VALUES (?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(token), 0) + 1 FROM orders
             WHERE date(order_date,'localtime') = date('now','localtime')))""",
          (request.session["user_id"], food[0]["name"], quantity, food[0]["price"] * quantity,
           address.strip(), phone.strip()))
    return go("/tokens?ordered=1")


# UPDATE AND DELETE
@app.post("/orders/{order_id}")
def change_order(request: Request, order_id: int, action: str = Form(...), status: str = Form(""),
                 quantity: int = Form(1), address: str = Form("")):
    if not logged_in(request):
        return go("/login")
    if is_admin(request):
        if action == "delete":
            query("DELETE FROM orders WHERE id = ?", (order_id,))
        elif status in ("Pending", "Preparing", "On the way", "Delivered", "Cancelled"):
            query("UPDATE orders SET status = ? WHERE id = ?", (status, order_id))
    else:
        # Customers can change only their own orders, and only while pending
        where = " WHERE id = ? AND user_id = ? AND status = 'Pending'"
        ids = (order_id, request.session["user_id"])
        if action == "delete":
            query("UPDATE orders SET status = 'Cancelled'" + where, ids)
        elif 1 <= quantity <= 20 and address.strip():
            query("UPDATE orders SET total_price = total_price / quantity * ?, quantity = ?, address = ?" + where,
                  (quantity, quantity, address.strip(), *ids))
    return go("/orders")


@app.post("/profile")
def update_profile(request: Request, full_name: str = Form(...), phone: str = Form(...), password: str = Form("")):
    if not logged_in(request) or is_admin(request):
        return go("/users")
    uid = request.session["user_id"]
    if full_name.strip():
        query("UPDATE users SET full_name = ?, phone = ? WHERE id = ?", (full_name.strip(), phone.strip(), uid))
        request.session["user_name"] = full_name.strip()
    if len(password) >= 6:
        query("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), uid))
    return go("/users")


@app.post("/users/{user_id}/delete")
def delete_user(request: Request, user_id: int):
    if is_admin(request) and user_id != request.session["user_id"]:
        query("DELETE FROM orders WHERE user_id = ?", (user_id,))
        query("DELETE FROM users WHERE id = ?", (user_id,))
    return go("/users")


@app.post("/foods")
def save_food(request: Request, action: str = Form("save"), food_id: int = Form(0),
              name: str = Form(""), price: float = Form(0), image: str = Form("")):
    if is_admin(request):
        if action == "delete":
            query("DELETE FROM foods WHERE id = ?", (food_id,))
        elif name.strip() and price > 0:
            if food_id:
                query("UPDATE foods SET name = ?, price = ?, image = ? WHERE id = ?", (name, price, image, food_id))
            else:
                query("INSERT INTO foods (name, price, image) VALUES (?, ?, ?)", (name, price, image))
    return go("/menu")


# LOGOUT
@app.post("/logout")
def logout(request: Request):

    request.session.clear()

    return RedirectResponse(
        url="/login",
        status_code=303
    )