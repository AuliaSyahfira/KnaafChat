# KnaafChat 🔐

## 👥 Kelompok 8

| No. | Nama Anggota | NIM |
|:---:|---|---|
| 1. | Aulia Syahfira - PM | 251402104 |
| 2. | Aliyah Briek Salem Ghuzie | 251402010 |
| 3. | Ainuha Suraiya | 251402122 |
| 4. | Muhammad Kevin Ramadhan | 251402013 |
| 5. | Hadziq Naufal Sinaga | 251402095 |


---

**KnaafChat — Connecting Privately, Communicating Securely.**

## Menjalankan melalui HTTPS Tailscale

Browser hanya mengaktifkan Web Crypto (yang diperlukan untuk E2EE) pada halaman aman. Untuk akses dari perangkat lain, jalankan server seperti biasa di port `8000`, lalu pada mesin server aktifkan Tailscale Serve:

```powershell
tailscale serve --bg 8000
```

Buka URL HTTPS Tailscale yang ditampilkan oleh perintah tersebut, bukan alamat IP Tailscale dengan `http://`. Jika halaman dibuka melalui HTTP, aplikasi akan menjelaskan bahwa E2EE tidak tersedia dan mencegah room dibuat tanpa enkripsi yang berfungsi.