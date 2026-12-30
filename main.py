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
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@12345")


# FOOD MENU
food_items = [
    {
        "id": 1,
        "name": "Chicken Momo",
        "description": "Delicious steamed chicken dumplings.",
        "price": 150,
        "emoji": "🥟"
    },
    {
        "id": 2,
        "name": "Chicken Chowmein",
        "description": "Tasty noodles with chicken and vegetables.",
        "price": 180,
        "emoji": "🍜"
    },
    {
        "id": 3,
        "name": "Chicken Burger",
        "description": "Fresh burger with crispy chicken.",
        "price": 220,
        "emoji": "🍔"
    },
    {
        "id": 4,
        "name": "French Fries",
        "description": "Crispy and golden potato fries.",
        "price": 120,
        "emoji": "🍟"
    },
    {
        "id": 5,
        "name": "Pizza",
        "description": "Cheesy pizza with fresh toppings.",
        "price": 350,
        "emoji": "🍕"
    },
    {
        "id": 6,
        "name": "Cold Drink",
        "description": "Refreshing chilled drink.",
        "price": 60,
        "emoji": "🥤"
    }
]


# DATABASE CONNECTION
def get_db():
    conn = sqlite3.connect("users.db")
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
        SELECT o.id, o.food_name, o.quantity, o.total_price,
               u.full_name AS customer,
               datetime(o.order_date, 'localtime') AS order_date,
               (SELECT COUNT(*) FROM orders x
                WHERE date(x.order_date, 'localtime') = date(o.order_date, 'localtime')
                  AND x.id <= o.id) AS token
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
    orders = get_orders(request)
    return render(request, "dashboard.html", orders=orders, period=period,
                  chart=build_chart(orders, period),
                  user_name=request.session["user_name"])


@app.get("/orders")
def orders_page(request: Request):
    return render(request, "orders.html")


@app.get("/menu")
def menu_page(request: Request):
    if is_admin(request):
        return RedirectResponse(url="/dashboard", status_code=303)
    return render(request, "menu.html", food_items=food_items)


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
        SELECT u.full_name, u.email, u.phone, COUNT(o.id) AS orders
        FROM users u LEFT JOIN orders o ON o.user_id = u.id
        WHERE ? OR u.id = ?
        GROUP BY u.id
    """, (admin, request.session["user_id"])).fetchall()
    conn.close()
    return render(request, "users.html", users=users)


# CHECKOUT PAGE
@app.post("/checkout")
def checkout(request: Request, food_id: int = Form(...), quantity: int = Form(...)):
    if "user_id" not in request.session:
        return RedirectResponse(url="/login", status_code=303)
    if is_admin(request):
        return RedirectResponse(url="/dashboard", status_code=303)

    food = next((item for item in food_items if item["id"] == food_id), None)
    if food is None or quantity < 1 or quantity > 20:
        return RedirectResponse(url="/menu", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="checkout.html",
        context={"food": food, "quantity": quantity, "total": food["price"] * quantity}
    )


# PLACE FOOD ORDER
@app.post("/order")
def place_order(
    request: Request,
    food_id: int = Form(...),
    quantity: int = Form(...)
):

    if "user_id" not in request.session:
        return RedirectResponse(
            url="/login",
            status_code=303
        )

    if is_admin(request):
        return RedirectResponse(url="/dashboard", status_code=303)

    if quantity < 1 or quantity > 20:
        return RedirectResponse(
            url="/menu",
            status_code=303
        )

    food = next(
        (item for item in food_items if item["id"] == food_id),
        None
    )

    if food is None:
        return RedirectResponse(
            url="/menu",
            status_code=303
        )

    total = food["price"] * quantity

    conn = get_db()

    conn.execute("""
        INSERT INTO orders
        (user_id, food_name, quantity, total_price)
        VALUES (?, ?, ?, ?)
    """, (
        request.session["user_id"],
        food["name"],
        quantity,
        total
    ))

    conn.commit()
    conn.close()

    return RedirectResponse(
        url="/tokens?ordered=1",
        status_code=303
    )


# LOGOUT
@app.post("/logout")
def logout(request: Request):

    request.session.clear()

    return RedirectResponse(
        url="/login",
        status_code=303
    )