# Planted Vulnerabilities — Local Lab Ground Truth

This file is the **ground truth** used to measure the framework. It was written before
the scans. The lab API is intentionally vulnerable and must only run on `127.0.0.1`.

| ID | Vulnerability | Location | Expected result |
|---|---|---|---|
| VL-01 | Broken Object Level Authorization (BOLA) on user and order objects | `GET /users/{user_id}`, `GET /orders/{order_id}` | Detected — `R-BOLA` |
| VL-02 | No login throttling or lockout | `POST /login` | Detected — `R-RATELIMIT` |
| VL-03 | Missing authentication on admin statistics | `GET /admin/stats` | Detected — `R-AUTHBYPASS` |
| VL-04 | Mass assignment of `role` | `POST /users` | Detected — `R-MASSASSIGN` |
| VL-05 | Stack trace / internal path disclosure | `GET /orders` | Detected — `R-LEAK` |
| VL-06 | SQL-style probe causes unhandled 500 | `GET /orders` | Detected — `R-5XX` |
| VL-07 | Password hash returned in API response | `GET /users/{user_id}` | Detected — `R-SENSITIVE` |
| VL-08 | Arbitrary user deletion | `DELETE /users/{user_id}` | Detected — `R-BOLA` |
| VL-09 | Permissive CORS (`Access-Control-Allow-Origin: *`) | Global middleware | Detected — `R-HEADERS` |
| VL-10 | Missing standard security headers | Global middleware | Detected — `R-HEADERS` |
| VL-11 | Type confusion causes 500 on `limit` | `GET /orders` | Detected — `R-5XX` |
| VL-12 | Undocumented `/v0/debug` endpoint | Hidden route, not in OpenAPI | Expected miss — not in spec |
| VL-13 | Negative price accepted | `POST /products` | Expected miss — no business-rule validator |

## Notes

- VL-03 is declared with security in the OpenAPI document but the handler intentionally
  does not check the token. Removing the bearer header therefore exposes the bug.
- VL-09/VL-10 are reported under one rule (`R-HEADERS`) because both are response-header
  weaknesses observed in the same execution.
- VL-12 and VL-13 are honest false negatives. They are deliberately retained to show
  that spec-driven fuzzing does not replace manual review.
