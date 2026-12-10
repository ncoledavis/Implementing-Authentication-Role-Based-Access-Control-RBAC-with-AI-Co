# AuthN + RBAC Demo (Node/Express)

## Run
```
npm install
cp .env.example .env   # optional: set JWT_SECRET (>=32 chars); a demo fallback is used otherwise
npm start              # http://localhost:3000
npm test               # 18 automated security/QA tests
```

## Demo admin
`admin@yahoo.com` / `123` is hardcoded in `src/admin.js` (password stored as a bcrypt hash, not plaintext), so it works in every environment without a database.
This is a deliberately weak, publicly documented demo credential. Do not use it for real data.

## Endpoints
| Route | Access |
|---|---|
| GET /api/public | anyone |
| POST /api/register, /api/login, /api/logout | anyone |
| GET /api/profile | any authenticated user |
| GET /api/admin/users | Admin only (server-enforced) |

## Security audit (checklist)
| Check | Result |
|---|---|
| Password storage | bcrypt, cost 12, salted. Passwords limited to 10-72 chars (bcrypt truncates at 72 bytes). |
| Server-side enforcement | `requireAuth` + `requireRole('Admin')` middleware. The frontend only displays state. |
| Role source | Role is read from the DB on every request, never from the token. Registration ignores any `role` field. Admin is seeded from env. |
| Token safety | HS256 pinned (blocks `alg=none`), 30 min expiry, HttpOnly + SameSite=Strict (+Secure in production) cookie, so JS cannot read it. |
| Secrets | `JWT_SECRET` from env is used when set. If unset, a built-in **demo-only** fallback in `src/secret.js` is used and a warning is logged. With the fallback, anyone who reads the repo can forge tokens, so set a real secret for anything beyond a demo. |
| Data exposure | Queries select explicit columns, so `password_hash` is never returned. |
| Error leakage | Login returns the same 401 for unknown user and wrong password. A dummy bcrypt compare equalizes timing. Register auto-logs-in the new User; a duplicate email returns 409 and never issues a session. |
| Other | helmet headers, rate limit on auth routes, zod validation, JSON-only writes, parameterized SQL, generic 500s. |

## Manual QA matrix
| # | Test | Expected |
|---|---|---|
| 1 | Register valid user | 201 |
| 2 | Register with `"role":"Admin"` | Account is created as User |
| 3 | Login wrong password / unknown email | Identical 401 |
| 4 | /api/profile with no login | 401 |
| 5 | /api/admin/users as User | 403 |
| 6 | /api/admin/users as Admin | 200, no hashes |
| 7 | Tampered, expired, `alg=none`, wrong-secret token | 401 |
| 8 | Token with forged `role: Admin` | 403 |
| 9 | SQL injection in login | 401 |
| 10 | After logout, /api/profile | 401 |
| 11 | 20+ rapid login attempts | 429 |

Tests 1-10 are automated in `test/security.test.js`.
