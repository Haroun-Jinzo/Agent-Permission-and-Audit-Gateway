INSERT INTO sales_summary (month, revenue_cents)
VALUES
    ('2026-10', 125000),
    ('2026-11', 141500)
ON CONFLICT(month) DO UPDATE SET revenue_cents = excluded.revenue_cents;

INSERT INTO product_catalog (sku, name, price_cents)
VALUES
    ('DEMO-001', 'Sample Notebook', 1299),
    ('DEMO-002', 'Sample Pen Set', 599)
ON CONFLICT(sku) DO UPDATE SET
    name = excluded.name,
    price_cents = excluded.price_cents;
