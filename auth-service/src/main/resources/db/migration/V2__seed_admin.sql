INSERT INTO users (id, email, password_hash, full_name, role, status)
VALUES (gen_random_uuid(), 'admin@shopflow.local', '$2y$12$WyL1w.c/OBS292txC0o4P.a6oAqErpoOw9Of357R454bALzkPWWLC', 'ShopFlow Admin', 'ADMIN', 'ACTIVE')
ON CONFLICT (email) DO NOTHING;