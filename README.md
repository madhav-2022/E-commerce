# Aarohan Market

An original, responsive storefront demo built with FastAPI and SQLite.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). The SQLite database (`commerce.sqlite3`) and sample products are created automatically on first run. API documentation is available at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## Included flows

- Product catalogue, category browsing, search, sorting, stock display, and discounts
- Persistent guest shopping bag, quantity controls, and stock validation
- Account registration, sign-in, and sign-out
- Signed-in wishlist and order history
- Checkout with address and cash-on-delivery demo orders
- Stock reduction and order-item snapshots when an order is placed

This is a starter storefront, not a production payment or fulfilment service. The only checkout method is cash on delivery. Before deploying, enable secure HTTPS cookies, configure production secrets and database backups, and integrate a payment provider if needed.
