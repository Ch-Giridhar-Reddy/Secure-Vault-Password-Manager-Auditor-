# SecureVault: A Password Manager and Security Auditor in C

**Course:** Programming in C (`1BPIC105/205`) — BMS Institute of Technology & Management (VTU)  
**Assessment:** Continuous Comprehensive Assessment (CCA) — Progressive Problem-Solving and Application Development  
**Team:** Individual

## Problem Statement

Weak, reused, and insecurely stored passwords are among the most common causes of account breaches. **SecureVault** is a console-based C application developed progressively across Modules 1–5 of the syllabus, culminating in an extended Version 6.0 with persistent file handling. It authenticates the user with a master password and limited login attempts, manages multiple account credentials (store, view, update, delete), evaluates password strength, detects weak and duplicate passwords, protects stored passwords with an educational cipher, maintains an access log, and generates a security audit report.

---

## Progressive Version Roadmap (Strict Syllabus Alignment)

Versions **v1.0 through v5.2** strictly adhere to the concepts taught up to their respective syllabus modules. **Version 6.0** goes beyond the syllabus to add persistent file handling (`FILE *`), `<time.h>` timestamps, and `<ctype.h>` helpers.

| File | Module | Key Syllabus Concepts Used | SecureVault Capabilities Added |
| :--- | :--- | :--- | :--- |
| `SecureVault_v1_0.c` | **Module 1** | Structure of C program, `int`/`char`/`float`, initialization, `#define`, `const`, formatted `printf`/`scanf` | Single master code check, single numeric/char credential entry, formatted table display |
| `SecureVault_v2_0.c` | **Module 2.0** | `while`, `do...while`, nested `if-else`, `&&`, `\|\|`, input buffer clearing | 3-attempt login lockout, validated account entry |
| `SecureVault_v2_1.c` | **Module 2.1** | `switch` multiway selection, `do...while` menu loop | Interactive menu: Store, View, Update, and Delete single credential |
| `SecureVault_v2_2.c` | **Module 2.2** | `for` loop, `else-if` chain, conditional operator (`?:`), explicit `(float)` cast | Password strength audit with percentage score and visual ASCII strength bar |
| `SecureVault_v3_0.c` | **Module 3.0** | User-defined functions, prototypes, pass-by-value & return values (no pointers) | Full modularization into clean helper and feature functions |
| `SecureVault_v3_1.c` | **Module 3.1** | Global scope vs local scope | Session-wide global counters (failed logins, vault actions) vs local function variables |
| `SecureVault_v3_2.c` | **Module 3.2** | Recursion vs iteration, base cases, Fibonacci numbers | Recursive & iterative Fibonacci backoff, recursive password-code digit counter, recursive security layer score |
| `SecureVault_v4_0.c` | **Module 4.0** | 1D & 2D arrays, C strings, `\0` delimiter, index bounds checking (no `<string.h>`, no pointers) | **String master password** (`Vault@123`), multiple accounts in 2D char arrays, manual string length/equality |
| `SecureVault_v4_1.c` | **Module 4.1** | `<string.h>`: `strlen`, `strcmp`, `strcpy`, `strcat` | Character-by-character password strength scoring, account search, duplicate password detection, formatted labels |
| `SecureVault_v4_2.c` | **Module 4.2** | Full array & string integration (no pointers/structs) | Update & Delete (2D array row shifting), printable Caesar cipher, in-memory 2D access log, audit summary |
| `SecureVault_v5_0.c` | **Module 5.0** | `typedef`, basic `struct`, dot operator (`.`), struct assignment | Replaces parallel 2D arrays with `Credential` struct array + full CRUD |
| `SecureVault_v5_1.c` | **Module 5.1** | Pointers (`*`, `&`), arrow operator (`->`), pointer arithmetic (`ptr++`), nested `struct` | Pointer-based vault traversal, `SecurityMeta` nested struct, search/update/delete via pointers, `AuditReport` |
| `SecureVault_v5_2.c` | **Module 5.2** | Tagged `union` (`AccessLogEntry`), pointers, nested structs, Caesar cipher | Complete Modules 1–5 integration: encrypted `Credential` structs, tagged union access log, full audit report |
| **`SecureVault_v6_0.c`** | **Extended (Beyond Syllabus)** | **File I/O (`FILE *`)**, `<time.h>`, `<ctype.h>`, **XOR + Hex cipher** | **One-time `char[]` master password setup saved as constant (`master_password.dat`)**, persistent encrypted vault (`vault_data.dat`), timestamped access log (`access_log.txt`), exportable security audit report (`audit_report.txt`), full CRUD, masked/unmasked view, case-insensitive search |

---

## Build & Run Instructions

Compile any version cleanly with GCC (`-std=c11 -Wall -Wextra -Wpedantic`):

```bash
gcc -std=c11 -Wall -Wextra -Wpedantic SecureVault_v6_0.c -o SecureVault_v6_0.exe
./SecureVault_v6_0.exe
```

### Default Demo Credentials
- **v1.0 – v3.2** (Numeric Master Code, before strings in Module 4): `123456`
- **v4.0 – v5.2** (String Master Password): `Vault@123`
- **v6.0** (Persistent Master Password): Set your own full `char[]` master password (min 6 characters, letters/digits/symbols) on the first run; it is encrypted and stored in `master_password.dat` and used as the constant master password on all subsequent runs.

### Files Generated by `SecureVault_v6_0.exe`
- `master_password.dat` — XOR + Hex encrypted master password (created once on first setup)
- `vault_data.dat` — Stored credentials with XOR + Hex encrypted passwords and strength scores
- `access_log.txt` — Timestamped log of logins, failed attempts, lockouts, and vault operations
- `audit_report.txt` — Exported security audit summary listing weak and duplicate passwords
