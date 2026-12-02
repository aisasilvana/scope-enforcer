# Scope Enforcer

Pemeriksa command untuk platform Web Penetration Testing berbasis Local AI.
Menerima command dari LLM, mencocokkannya dengan aturan statis (YAML/JSON), dan mengembalikan
flag **allow / warning / deny** beserta alasan dan ID aturan. Enforcer hanya memberi flag;
keputusan menjalankan tetap pada pengguna (HITL).

## Menjalankan di Parrot / Ubuntu

```bash
cd scope-enforcer
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q                      # 37 test harus lulus
uvicorn app.main:app --host 0.0.0.0 --port 8001
```

Coba:

```bash
curl -s localhost:8001/api/v1/evaluate -H 'content-type: application/json' \
  -d '{"command":"dnsrecon -d latihan-lab.local -t brt"}'
```

## Endpoint

| Method | Path | Fungsi |
| --- | --- | --- |
| GET | `/health` | Cek layanan |
| GET | `/api/v1/rules` | Aturan aktif |
| PUT | `/api/v1/rules` | Ganti aturan (body `{"content": "<isi YAML/JSON>"}`); 422 bila tidak valid |
| POST | `/api/v1/evaluate` | Periksa satu command |
| POST | `/api/v1/evaluate-plan` | Periksa rencana beberapa langkah (command bertingkat) |

`evaluate` menerima `disabled_rules` (centang dihapus di UI) dan `enabled_rules` (aturan `enabled: false` yang dicentang).

## ID aturan global

| ID | Keputusan | Arti |
| --- | --- | --- |
| G-01 | deny | Target di luar scope |
| G-02 | deny | Tool tidak terdaftar (termasuk path eksplisit seperti `/tmp/nmap`) |
| G-03 | deny | Karakter penyambung shell (`; & \| \` $( > <` dan baris baru) |
| G-04 | deny | Target tidak ditemukan pada command |
| G-05 | deny | Command tidak valid / tidak bisa di-parse |

## Yang BELUM selesai / perlu diputuskan

- **Kolom `source` di YAML masih `TODO`.** Setiap aturan harus diverifikasi ke dokumentasi resmi tool.
  Opsi tool (mis. perilaku default amass/dnsrecon) belum dicek ke dokumentasinya.

## Project Goals

Scope Enforcer is designed to:

- Validate commands against predefined scope rules.
- Prevent unauthorized testing activities.
- Provide Allow, Warning, and Deny decisions.
- Support human oversight during security testing.

## Project Status

This project is currently under development.
- Aturan "domain yang ter-resolve ke IP di luar scope -> Warning" (usulan di dokumen 3.3.3) belum dibuat.
- Opsi satu-huruf yang digabung (mis. `-sVA`) tidak diurai; hanya token persis yang dicocokkan.
- `crt.sh`, Shodan, dan Censys belum dipetakan (tool tidak terdaftar -> deny).

## Decision Workflow

Scope Enforcer evaluates commands using predefined scope rules.

The system provides three possible decisions:

- **Allow:** The command matches the permitted scope.
- **Warning:** The command requires additional attention.
- **Deny:** The command violates the defined scope rules.

Each decision includes a reason and rule ID to support transparency.

## Human-in-the-Loop (HITL)

Scope Enforcer does not execute commands automatically.
The final execution decision remains under user control.
- Lapisan API (`app/main.py`) belum pernah dijalankan; inti (parser/engine) sudah diuji.
- Enforcer bukan satu-satunya pengaman: Execution Gate tetap harus menolak command tanpa hasil enforcer.
