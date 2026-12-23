\# POS Bakery Realtime WebSocket Server



Server notifikasi realtime berbasis Node.js (`ws`) sebagai layanan pendukung REST API PHP dan client Java Swing. Server ini bukan sumber kebenaran transaksi atau pembayaran.



\## Menjalankan Server



```powershell

npm install

Copy-Item .env.example .env

\# Isi AUTH\_SECRET dan REALTIME\_SHARED\_SECRET agar sama dengan backend PHP

npm start

