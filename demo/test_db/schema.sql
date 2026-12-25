CREATE TABLE IF NOT EXISTS sales_summary (
    month TEXT PRIMARY KEY,
    revenue_cents INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS product_catalog (
    sku TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    price_cents INTEGER NOT NULL
);
