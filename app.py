from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field


ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / "commerce.sqlite3"
COOKIE_SECURE = False  # Set True when serving over HTTPS.
SESSION_DAYS = 30
CART_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
PASSWORD_ITERATIONS = 310_000

app = FastAPI(title="Aarohan Market API", version="1.0.0")

SEED_PRODUCTS = [
    ("Everyday Wireless Headphones", "Electronics", 1499, 2199, "🎧", "Sound, comfort, and long-lasting battery for everyday listening.", 32, 4.6),
    ("Smart Fitness Watch", "Electronics", 2299, 3499, "⌚", "Track your movement, sleep, and daily goals at a glance.", 24, 4.4),
    ("Canvas Travel Backpack", "Fashion", 899, 1399, "🎒", "A roomy, durable carry-all for commutes and weekend trips.", 45, 4.5),
    ("Brewday Coffee Maker", "Home", 1799, 2499, "☕", "A simple countertop coffee maker for your morning ritual.", 18, 4.3),
    ("Daily Hydration Bottle", "Home", 499, 799, "🧴", "Reusable stainless-steel bottle with a leak-resistant lid.", 60, 4.2),
    ("Classic Running Shoes", "Fashion", 1899, 2799, "👟", "Lightweight cushioning made for walks, runs, and everything between.", 27, 4.5),
    ("Fiction: The Far Shore", "Books", 349, 499, "📚", "A thoughtful, page-turning story for your next quiet evening.", 80, 4.7),
    ("Desk Plant Set", "Home", 699, 999, "🪴", "Three easy-care greens to bring a little life to your workspace.", 36, 4.1),
    ("Compact Bluetooth Speaker", "Electronics", 1199, 1799, "🔊", "Pocket-sized sound with a sturdy shell for taking outdoors.", 29, 4.4),
    ("Soft Knit Throw", "Home", 999, 1599, "🧶", "A cosy, textured throw for the sofa, reading chair, or bed.", 21, 4.6),
    ("Everyday Cotton Tee", "Fashion", 599, 899, "👕", "A relaxed-fit cotton staple in an easy-to-style everyday colour.", 54, 4.2),
    ("Sketchbook & Pencil Set", "Books", 449, 649, "✏️", "A smooth-paper sketchbook paired with pencils for new ideas.", 42, 4.5),
]


@contextmanager
def db_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DATABASE, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_conn() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                price INTEGER NOT NULL CHECK (price >= 0),
                original_price INTEGER NOT NULL CHECK (original_price >= price),
                emoji TEXT NOT NULL,
                description TEXT NOT NULL,
                stock INTEGER NOT NULL CHECK (stock >= 0),
                rating REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cart_items (
                cart_id TEXT NOT NULL,
                product_id INTEGER NOT NULL REFERENCES products(id),
                quantity INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 99),
                PRIMARY KEY (cart_id, product_id)
            );
            CREATE TABLE IF NOT EXISTS wishlist_items (
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
                PRIMARY KEY (user_id, product_id)
            );
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id),
                total INTEGER NOT NULL,
                address TEXT NOT NULL,
                payment_method TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Placed',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS order_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
                product_id INTEGER NOT NULL REFERENCES products(id),
                product_name TEXT NOT NULL,
                unit_price INTEGER NOT NULL,
                quantity INTEGER NOT NULL
            );
            """
        )
        if db.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            db.executemany(
                """INSERT INTO products
                   (name, category, price, original_price, emoji, description, stock, rating)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                SEED_PRODUCTS,
            )


init_db()


def product_dict(row: sqlite3.Row) -> dict:
    return dict(row)


def create_password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PASSWORD_ITERATIONS)
    return f"{salt.hex()}:{hashed.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    salt_hex, hash_hex = stored_hash.split(":", 1)
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt_hex), PASSWORD_ITERATIONS
    )
    return secrets.compare_digest(candidate.hex(), hash_hex)


def current_user(request: Request) -> sqlite3.Row:
    token = request.cookies.get("market_session")
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in to continue.")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with db_conn() as db:
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        user = db.execute(
            """SELECT users.id, users.name, users.email
               FROM sessions JOIN users ON users.id = sessions.user_id
               WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
            (token_hash, now),
        ).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="Your session has expired. Please sign in.")
    return user


def get_cart_id(request: Request, response: Response) -> str:
    cart_id = request.headers.get("x-cart-id") or request.cookies.get("market_cart")
    if cart_id is None:
        cart_id = secrets.token_hex(16)
    if not CART_ID_PATTERN.fullmatch(cart_id):
        raise HTTPException(status_code=400, detail="Invalid cart identifier.")
    response.set_cookie(
        "market_cart",
        cart_id,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=60 * 60 * 24 * 30,
    )
    return cart_id


class RegisterBody(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class LoginBody(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class CartItemBody(BaseModel):
    product_id: int = Field(gt=0)
    quantity: int = Field(ge=1, le=99)


class QuantityBody(BaseModel):
    quantity: int = Field(ge=0, le=99)


class OrderBody(BaseModel):
    address: str = Field(min_length=10, max_length=500)
    payment_method: str = Field(pattern="^Cash on delivery$")


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(ROOT / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/products")
def list_products(
    q: str = "",
    category: str = "",
    sort: str = "featured",
) -> dict:
    query = "SELECT * FROM products WHERE stock >= 0"
    params: list[object] = []
    if q.strip():
        query += " AND (name LIKE ? OR description LIKE ? OR category LIKE ?)"
        term = f"%{q.strip()}%"
        params.extend([term, term, term])
    if category and category.lower() != "all":
        query += " AND category = ?"
        params.append(category)
    order_by = {
        "price_asc": "price ASC",
        "price_desc": "price DESC",
        "rating": "rating DESC",
        "featured": "id ASC",
    }.get(sort)
    if order_by is None:
        raise HTTPException(status_code=400, detail="Unsupported sort option.")
    query += f" ORDER BY {order_by}"
    with db_conn() as db:
        rows = db.execute(query, params).fetchall()
    return {"products": [product_dict(row) for row in rows]}


@app.get("/api/categories")
def list_categories() -> dict:
    with db_conn() as db:
        categories = db.execute(
            "SELECT DISTINCT category FROM products ORDER BY category"
        ).fetchall()
    return {"categories": [row["category"] for row in categories]}


@app.post("/api/auth/register", status_code=201)
def register(body: RegisterBody, response: Response) -> dict:
    email = body.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    with db_conn() as db:
        try:
            cursor = db.execute(
                "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (
                    body.name.strip(),
                    email,
                    create_password_hash(body.password),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="An account with this email already exists.") from exc
        user = {"id": cursor.lastrowid, "name": body.name.strip(), "email": email}
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (
                hashlib.sha256(token.encode()).hexdigest(),
                user["id"],
                (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).isoformat(),
            ),
        )
    response.set_cookie(
        "market_session",
        token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=SESSION_DAYS * 24 * 60 * 60,
    )
    return {"user": user}


@app.post("/api/auth/login")
def login(body: LoginBody, response: Response) -> dict:
    with db_conn() as db:
        row = db.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ? COLLATE NOCASE",
            (body.email.strip(),),
        ).fetchone()
        if row is None or not verify_password(body.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Email or password is incorrect.")
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (
                hashlib.sha256(token.encode()).hexdigest(),
                row["id"],
                (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).isoformat(),
            ),
        )
    response.set_cookie(
        "market_session",
        token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=SESSION_DAYS * 24 * 60 * 60,
    )
    return {"user": {"id": row["id"], "name": row["name"], "email": row["email"]}}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response) -> dict:
    token = request.cookies.get("market_session")
    if token:
        with db_conn() as db:
            db.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (hashlib.sha256(token.encode()).hexdigest(),),
            )
    response.delete_cookie("market_session", httponly=True, samesite="lax")
    return {"status": "signed out"}


@app.get("/api/auth/me")
def me(request: Request) -> dict:
    if not request.cookies.get("market_session"):
        return {"user": None}
    user = current_user(request)
    return {"user": dict(user)}


def read_cart(db: sqlite3.Connection, cart_id: str) -> dict:
    rows = db.execute(
        """SELECT products.id, products.name, products.category, products.price,
                  products.original_price, products.emoji, products.stock, cart_items.quantity
           FROM cart_items JOIN products ON products.id = cart_items.product_id
           WHERE cart_items.cart_id = ? ORDER BY products.id""",
        (cart_id,),
    ).fetchall()
    items = [dict(row) for row in rows]
    return {
        "items": items,
        "count": sum(item["quantity"] for item in items),
        "subtotal": sum(item["price"] * item["quantity"] for item in items),
    }


@app.get("/api/cart")
def cart(request: Request, response: Response) -> dict:
    cart_id = get_cart_id(request, response)
    with db_conn() as db:
        return read_cart(db, cart_id)


@app.post("/api/cart/items")
def add_cart_item(body: CartItemBody, request: Request, response: Response) -> dict:
    cart_id = get_cart_id(request, response)
    with db_conn() as db:
        product = db.execute(
            "SELECT stock FROM products WHERE id = ?", (body.product_id,)
        ).fetchone()
        if product is None:
            raise HTTPException(status_code=404, detail="Product not found.")
        existing = db.execute(
            "SELECT quantity FROM cart_items WHERE cart_id = ? AND product_id = ?",
            (cart_id, body.product_id),
        ).fetchone()
        quantity = body.quantity + (existing["quantity"] if existing else 0)
        if quantity > product["stock"]:
            raise HTTPException(status_code=409, detail="There is not enough stock for that quantity.")
        db.execute(
            """INSERT INTO cart_items (cart_id, product_id, quantity) VALUES (?, ?, ?)
               ON CONFLICT(cart_id, product_id) DO UPDATE SET quantity = excluded.quantity""",
            (cart_id, body.product_id, quantity),
        )
        return read_cart(db, cart_id)


@app.patch("/api/cart/items/{product_id}")
def update_cart_item(
    product_id: int, body: QuantityBody, request: Request, response: Response
) -> dict:
    cart_id = get_cart_id(request, response)
    with db_conn() as db:
        if body.quantity == 0:
            db.execute(
                "DELETE FROM cart_items WHERE cart_id = ? AND product_id = ?",
                (cart_id, product_id),
            )
        else:
            product = db.execute("SELECT stock FROM products WHERE id = ?", (product_id,)).fetchone()
            if product is None:
                raise HTTPException(status_code=404, detail="Product not found.")
            if body.quantity > product["stock"]:
                raise HTTPException(status_code=409, detail="There is not enough stock for that quantity.")
            db.execute(
                """INSERT INTO cart_items (cart_id, product_id, quantity) VALUES (?, ?, ?)
                   ON CONFLICT(cart_id, product_id) DO UPDATE SET quantity = excluded.quantity""",
                (cart_id, product_id, body.quantity),
            )
        return read_cart(db, cart_id)


@app.delete("/api/cart/items/{product_id}")
def remove_cart_item(product_id: int, request: Request, response: Response) -> dict:
    cart_id = get_cart_id(request, response)
    with db_conn() as db:
        db.execute(
            "DELETE FROM cart_items WHERE cart_id = ? AND product_id = ?",
            (cart_id, product_id),
        )
        return read_cart(db, cart_id)


@app.get("/api/wishlist")
def get_wishlist(request: Request) -> dict:
    user = current_user(request)
    with db_conn() as db:
        rows = db.execute(
            """SELECT products.* FROM wishlist_items
               JOIN products ON products.id = wishlist_items.product_id
               WHERE wishlist_items.user_id = ? ORDER BY products.id""",
            (user["id"],),
        ).fetchall()
    return {"products": [product_dict(row) for row in rows]}


@app.post("/api/wishlist/{product_id}")
def add_to_wishlist(product_id: int, request: Request) -> dict:
    user = current_user(request)
    with db_conn() as db:
        if db.execute("SELECT id FROM products WHERE id = ?", (product_id,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="Product not found.")
        db.execute(
            "INSERT OR IGNORE INTO wishlist_items (user_id, product_id) VALUES (?, ?)",
            (user["id"], product_id),
        )
    return {"status": "added"}


@app.delete("/api/wishlist/{product_id}")
def remove_from_wishlist(product_id: int, request: Request) -> dict:
    user = current_user(request)
    with db_conn() as db:
        db.execute(
            "DELETE FROM wishlist_items WHERE user_id = ? AND product_id = ?",
            (user["id"], product_id),
        )
    return {"status": "removed"}


@app.post("/api/orders", status_code=201)
def create_order(body: OrderBody, request: Request, response: Response) -> dict:
    user = current_user(request)
    cart_id = get_cart_id(request, response)
    with db_conn() as db:
        items = db.execute(
            """SELECT products.id, products.name, products.price, products.stock, cart_items.quantity
               FROM cart_items JOIN products ON products.id = cart_items.product_id
               WHERE cart_items.cart_id = ?""",
            (cart_id,),
        ).fetchall()
        if not items:
            raise HTTPException(status_code=400, detail="Your cart is empty.")
        for item in items:
            if item["quantity"] > item["stock"]:
                raise HTTPException(
                    status_code=409,
                    detail=f"Not enough stock remains for {item['name']}. Update your cart and try again.",
                )
        total = sum(item["price"] * item["quantity"] for item in items)
        cursor = db.execute(
            """INSERT INTO orders (user_id, total, address, payment_method, created_at)
               VALUES (?, ?, ?, ?, ?)""",
            (
                user["id"],
                total,
                body.address.strip(),
                body.payment_method,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        order_id = cursor.lastrowid
        for item in items:
            db.execute(
                """INSERT INTO order_items (order_id, product_id, product_name, unit_price, quantity)
                   VALUES (?, ?, ?, ?, ?)""",
                (order_id, item["id"], item["name"], item["price"], item["quantity"]),
            )
            db.execute(
                "UPDATE products SET stock = stock - ? WHERE id = ?",
                (item["quantity"], item["id"]),
            )
        db.execute("DELETE FROM cart_items WHERE cart_id = ?", (cart_id,))
    return {"order_id": order_id, "total": total, "status": "Placed"}


@app.get("/api/orders")
def list_orders(request: Request) -> dict:
    user = current_user(request)
    with db_conn() as db:
        orders = db.execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC", (user["id"],)
        ).fetchall()
        result = []
        for order in orders:
            items = db.execute(
                "SELECT product_name, unit_price, quantity FROM order_items WHERE order_id = ?",
                (order["id"],),
            ).fetchall()
            result.append({**dict(order), "items": [dict(item) for item in items]})
    return {"orders": result}
