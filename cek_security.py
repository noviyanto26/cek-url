import streamlit as st
import requests
import ssl
import socket
from datetime import datetime
from urllib.parse import urlparse

# Konfigurasi halaman Streamlit
st.set_page_config(page_title="Penganalisis Keamanan Web", page_icon="🛡️", layout="wide")

st.title("🛡️ Penganalisis Keamanan Web (Pemeriksaan Dasar)")
st.warning("**Peringatan:** Gunakan alat ini secara bertanggung jawab. Hanya lakukan pemindaian pada domain yang Anda miliki atau memiliki izin eksplisit untuk mengujinya.")

# Input URL dari pengguna
url_input = st.text_input("Masukkan URL lengkap (contoh: https://www.google.com)", "")

def check_security_headers(headers):
    """Menganalisis header keamanan HTTP dan memberikan rekomendasi."""
    results = []
    # Header keamanan yang umum dan penting
    security_headers = {
        'Strict-Transport-Security': 'Mencegah serangan downgrade protokol (dari HTTPS ke HTTP).',
        'Content-Security-Policy': 'Mencegah serangan XSS dengan membatasi sumber konten.',
        'X-Content-Type-Options': 'Mencegah browser dari MIME-sniffing.',
        'X-Frame-Options': 'Melindungi dari serangan clickjacking.',
        'Referrer-Policy': 'Mengontrol informasi referrer yang dikirim.',
        'Permissions-Policy': 'Mengontrol fitur browser yang dapat digunakan oleh halaman.'
    }

    for header, description in security_headers.items():
        if header in headers:
            results.append(f"✅ **Ditemukan:** `{header}`. {description}")
        else:
            results.append(f"❌ **Tidak Ditemukan:** `{header}`. Disarankan untuk menambahkan header ini.")

    # Pengecekan header non-keamanan yang bisa membocorkan informasi
    if 'Server' in headers:
        results.append(f"⚠️ **Informasi:** Header `Server` terdeteksi (`{headers['Server']}`). Ini bisa membocorkan versi dan jenis server.")
    if 'X-Powered-By' in headers:
        results.append(f"⚠️ **Informasi:** Header `X-Powered-By` terdeteksi (`{headers['X-Powered-By']}`). Ini bisa membocorkan teknologi backend (misal: PHP, ASP.NET).")

    return results

def check_ssl_certificate(hostname):
    """Memeriksa validitas dan tanggal kedaluwarsa sertifikat SSL."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443)) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry_date - datetime.now()).days

                if days_left < 0:
                    return [f"❌ **Sertifikat Kedaluwarsa:** Sertifikat telah kedaluwarsa pada {expiry_date.strftime('%Y-%m-%d')}.",
                            f"   - **Penerbit:** {cert['issuer'][0][0][1]}"]
                elif days_left < 30:
                    return [f"⚠️ **Sertifikat Akan Segera Kedaluwarsa:** Sisa waktu {days_left} hari (kedaluwarsa pada {expiry_date.strftime('%Y-%m-%d')}).",
                            f"   - **Penerbit:** {cert['issuer'][0][0][1]}"]
                else:
                    return [f"✅ **Sertifikat Valid:** Sisa waktu {days_left} hari.",
                            f"   - **Penerbit:** {dict(x[0] for x in cert['issuer']).get('organizationName', 'N/A')}"]
    except Exception as e:
        return [f"❌ **Gagal Memeriksa SSL:** Terjadi error: {e}"]

def scan_common_ports(hostname):
    """Memindai beberapa port TCP yang umum untuk melihat apakah terbuka."""
    results = []
    common_ports = {
        21: 'FTP', 22: 'SSH', 25: 'SMTP', 80: 'HTTP',
        110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 3306: 'MySQL',
        3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP Alternate'
    }
    for port, service in common_ports.items():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5) # Timeout cepat agar tidak terlalu lama
        try:
            if s.connect_ex((hostname, port)) == 0:
                results.append(f"⚠️ **Terbuka:** Port `{port}` ({service}) ditemukan terbuka.")
            # Tidak menampilkan port yang tertutup untuk menjaga output tetap bersih
        except socket.gaierror:
            return ["❌ **Error:** Hostname tidak dapat ditemukan."]
        finally:
            s.close()

    if not results:
        return ["✅ **Baik:** Tidak ada port umum yang ditemukan terbuka."]
    return results

if st.button("🔍 Analisis Sekarang"):
    if url_input:
        try:
            # Memastikan URL memiliki skema (http/https)
            if not url_input.startswith(('http://', 'https://')):
                url_input = 'https://' + url_input

            parsed_url = urlparse(url_input)
            hostname = parsed_url.hostname

            if not hostname:
                 raise ValueError("URL tidak valid, tidak dapat menemukan hostname.")

            with st.spinner(f"Menganalisis {url_input}..."):
                # 1. Mendapatkan response dari URL
                response = requests.get(url_input, timeout=10, headers={'User-Agent': 'MySecurityScanner/1.0'})
                response.raise_for_status() # Error jika status bukan 2xx

                st.subheader("Ringkasan Hasil")

                # 2. Menampilkan Status Kode
                if 200 <= response.status_code < 300:
                    st.success(f"**Status Kode:** {response.status_code} (OK)")
                else:
                    st.warning(f"**Status Kode:** {response.status_code}")

                # 3. Analisis Header
                with st.expander("🔬 Analisis Header Keamanan"):
                    header_results = check_security_headers(response.headers)
                    for result in header_results:
                        st.markdown(result)

                # 4. Analisis SSL (hanya untuk HTTPS)
                if parsed_url.scheme == 'https':
                    with st.expander("🔒 Pemeriksaan Sertifikat SSL/TLS"):
                        ssl_results = check_ssl_certificate(hostname)
                        for result in ssl_results:
                            st.markdown(result)
                else:
                     st.info("Pemeriksaan SSL dilewati karena URL menggunakan HTTP.")

                # 5. Pindai Port
                with st.expander("🚪 Pemindaian Port Umum"):
                     st.info("Memindai port umum... Ini mungkin memakan waktu beberapa detik.")
                     port_results = scan_common_ports(hostname)
                     for result in port_results:
                         st.markdown(result)

        except requests.exceptions.RequestException as e:
            st.error(f"Gagal terhubung ke URL: {e}")
        except ValueError as e:
            st.error(f"URL tidak valid: {e}")
        except Exception as e:
            st.error(f"Terjadi error yang tidak terduga: {e}")
    else:
        st.error("Mohon masukkan URL untuk dianalisis.")