#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import socket
import ssl
import datetime
import json
import shutil
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor

class AdvancedScanner:
    def __init__(self, target):
        self.target = target
        self.timeout = 10
        self.threads = 50
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
        
        self.scan_id = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
        self.target_clean = target.replace('https://', '').replace('http://', '').replace('/', '_')
        self.base_dir = f"logs/Web/{self.target_clean}"
        
        self.subdirs = {
            'logs': os.path.join(self.base_dir, "logs"),
            'reports': os.path.join(self.base_dir, "reports"),
            'vulnerabilities': os.path.join(self.base_dir, "vulnerabilities"),
            'ports': os.path.join(self.base_dir, "ports"),
            'subdomains': os.path.join(self.base_dir, "subdomains"),
            'sensitive_files': os.path.join(self.base_dir, "sensitive_files"),
            'headers': os.path.join(self.base_dir, "headers"),
            'ssl': os.path.join(self.base_dir, "ssl"),
            'technologies': os.path.join(self.base_dir, "technologies"),
            'real_files': os.path.join(self.base_dir, "real_files")
        }
        
        for dir_path in self.subdirs.values():
            os.makedirs(dir_path, exist_ok=True)
        
        self.results = {
            'target': target,
            'scan_id': self.scan_id,
            'scan_time': datetime.datetime.now().isoformat(),
            'vulnerabilities': [],
            'info': [],
            'open_ports': [],
            'subdomains': [],
            'technologies': [],
            'real_files_found': []
        }
        
        self.log_file = os.path.join(self.subdirs['logs'], "scan_log.txt")
        self.target_ip = None
        
    def clear_screen(self):
        os.system('clear' if os.name == 'posix' else 'cls')
        
    def get_terminal_width(self):
        try:
            return shutil.get_terminal_size().columns
        except:
            return 80
        
    def center_text(self, text, width=None):
        if width is None:
            width = self.get_terminal_width()
        if text is None or text == "":
            return " " * width
        if width > len(text):
            return text.center(width)
        return text
        
    def print_banner(self):
        width = self.get_terminal_width()
        if width > 100:
            width = 100
            
        banner_lines = [
            "\033[91m",
            "╔" + "═" * (width - 2) + "╗",
            "║" + " " * (width - 2) + "║",
            "║" + "   ██████  ▄████▄   ▄▄▄       ███▄    █  ███▄    █ ▓█████  ██▀███".center(width - 2) + "║",
            "║" + "  ▒██    ▒ ▒██▀ ▀█  ▒████▄     ██ ▀█   █  ██ ▀█   █ ▓█   ▀ ▓██ ▒ ██▒".center(width - 2) + "║",
            "║" + "  ░ ▓██▄   ▒▓█    ▄ ▒██  ▀█▄  ▓██  ▀█ ██▒▓██  ▀█ ██▒▒███   ▓██ ░▄█ ▒".center(width - 2) + "║",
            "║" + "    ▒   ██▒▒▓▓▄ ▄██▒░██▄▄▄▄██ ▓██▒  ▐▌██▒▓██▒  ▐▌██▒▒▓█  ▄ ▒██▀▀█▄".center(width - 2) + "║",
            "║" + "  ▒██████▒▒▒ ▓███▀ ░ ▓█   ▓██▒▒██░   ▓██░▒██░   ▓██░░▒████▒░██▓ ▒██▒".center(width - 2) + "║",
            "║" + "  ▒ ▒▓▒ ▒ ░░ ░▒ ▒  ░ ▒▒   ▓▒█░░ ▒░   ▒ ▒ ░ ▒░   ▒ ▒ ░░ ▒░ ░░ ▒▓ ░▒▓░".center(width - 2) + "║",
            "║" + "  ░ ░▒  ░ ░  ░  ▒     ▒   ▒▒ ░░ ░░   ░ ▒░░ ░░   ░ ▒░ ░ ░  ░  ░▒ ░ ▒░".center(width - 2) + "║",
            "║" + "  ░  ░  ░  ░          ░   ▒      ░   ░ ░    ░   ░ ░    ░     ░░   ░".center(width - 2) + "║",
            "║" + "        ░  ░ ░            ░  ░         ░          ░    ░  ░   ░".center(width - 2) + "║",
            "║" + "           ░".center(width - 2) + "║",
            "║" + " " * (width - 2) + "║",
            "╚" + "═" * (width - 2) + "╝",
            "\033[0m"
        ]
        
        for line in banner_lines:
            print(line)
            
    def print_header(self, text, char="═"):
        width = self.get_terminal_width()
        if width > 100:
            width = 100
        print("\033[97m")
        print(char * width)
        print(self.center_text(text, width))
        print(char * width)
        print("\033[0m")
        
    def log_to_file(self, message):
        with open(self.log_file, 'a', encoding='utf-8') as f:
            f.write(f"{datetime.datetime.now().isoformat()} - {message}\n")
    
    def log_vuln(self, name, severity, description, remediation, evidence=""):
        vuln_data = {
            'name': name, 
            'severity': severity, 
            'description': description, 
            'remediation': remediation,
            'evidence': evidence,
            'timestamp': datetime.datetime.now().isoformat()
        }
        self.results['vulnerabilities'].append(vuln_data)
        
        vuln_file = os.path.join(self.subdirs['vulnerabilities'], f"{name.replace(' ', '_')}.json")
        with open(vuln_file, 'w', encoding='utf-8') as f:
            json.dump(vuln_data, f, indent=2)
        
        print(f"\033[91m[{severity}] {name}\033[0m")
        print(f"\033[97m  → {description}\033[0m")
        if evidence:
            print(f"\033[93m  📝 Evidencia: {evidence[:200]}\033[0m")
        print(f"\033[91m  ⚠ Remedio: {remediation}\033[0m")
        self.log_to_file(f"VULN [{severity}] {name}: {description}")
    
    def log_info(self, message):
        self.results['info'].append(message)
        print(f"\033[97m[*] {message}\033[0m")
        self.log_to_file(f"INFO: {message}")
    
    def log_success(self, message):
        print(f"\033[92m[+] {message}\033[0m")
        self.log_to_file(f"SUCCESS: {message}")
    
    def is_real_file(self, url, response):
        if response.status_code == 404:
            return False, "Not Found"
        
        if response.status_code in [301, 302, 307, 308]:
            location = response.headers.get('Location', '')
            if 'login' in location.lower() or 'auth' in location.lower():
                return False, "Redirect to login"
            return False, f"Redirect to {location}"
        
        if response.status_code == 403:
            content = response.text.lower()
            if 'access denied' in content or 'forbidden' in content or 'cloudflare' in content:
                return False, "Access denied by server"
        
        if response.status_code == 200:
            content = response.text.lower()
            
            redirect_patterns = ['redirecting', 'login', 'signin', 'auth', 'access denied', 'forbidden']
            for pattern in redirect_patterns:
                if pattern in content:
                    return False, f"Redirect/login page detected"
            
            content_length = len(content)
            if content_length < 100:
                if "not found" in content or "doesn't exist" in content:
                    return False, "File not found page"
            
            return True, "Real file accessible"
        
        return False, f"HTTP {response.status_code}"
    
    def resolve_domain(self):
        try:
            clean_target = self.target.replace('https://', '').replace('http://', '').split('/')[0]
            ip = socket.gethostbyname(clean_target)
            self.log_success(f"Resolución DNS: {clean_target} → {ip}")
            self.target_ip = ip
            
            dns_file = os.path.join(self.subdirs['reports'], "dns_info.json")
            with open(dns_file, 'w') as f:
                json.dump({'domain': clean_target, 'ip': ip, 'timestamp': self.results['scan_time']}, f, indent=2)
            return ip
        except Exception as e:
            self.log_vuln("Error DNS", "INFO", f"No se pudo resolver el dominio: {str(e)}", "Verificar el nombre del dominio")
            return None
    
    def scan_ports_basic(self, ip):
        self.log_info("Escaneando puertos comunes...")
        common_ports = [21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443,8888]
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    try:
                        service = socket.getservbyport(port)
                    except:
                        service = "unknown"
                    self.results['open_ports'].append({"port": port, "protocol": "TCP", "service": service})
                    self.log_success(f"Puerto TCP {port} abierto ({service})")
                sock.close()
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            executor.map(scan_port, common_ports)
        
        ports_file = os.path.join(self.subdirs['ports'], "open_ports.json")
        with open(ports_file, 'w') as f:
            json.dump(self.results['open_ports'], f, indent=2)
        
        return self.results['open_ports']
    
    def check_ssl_tls(self):
        try:
            clean_target = self.target.replace('https://', '').replace('http://', '').split('/')[0]
            context = ssl.create_default_context()
            with socket.create_connection((clean_target, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=clean_target) as ssock:
                    cert = ssock.getpeercert()
                    expire_date = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_left = (expire_date - datetime.datetime.now()).days
                    
                    if days_left < 7:
                        self.log_vuln("Certificado SSL expirado o próximo a expirar", "HIGH", f"Expira en {days_left} días", "Renovar certificado inmediatamente", f"Expiración: {cert['notAfter']}")
                    elif days_left < 30:
                        self.log_vuln("Certificado SSL próximo a expirar", "MEDIUM", f"Expira en {days_left} días", "Renovar certificado", f"Expiración: {cert['notAfter']}")
                    else:
                        self.log_success(f"SSL/TLS activo - Versión: {ssock.version()} - Válido por {days_left} días")
                    
                    ssl_info = {
                        'version': ssock.version(),
                        'expires': cert['notAfter'],
                        'days_left': days_left,
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer'])
                    }
                    ssl_file = os.path.join(self.subdirs['ssl'], "ssl_info.json")
                    with open(ssl_file, 'w') as f:
                        json.dump(ssl_info, f, indent=2)
        except Exception as e:
            self.log_vuln("SSL/TLS débil o inexistente", "HIGH", "El sitio no usa HTTPS o tiene SSL mal configurado", "Implementar HTTPS con certificado válido", str(e))
    
    def check_security_headers(self):
        self.log_info("Verificando headers de seguridad...")
        try:
            target_url = f"https://{self.target}" if not self.target.startswith(('http://', 'https://')) else self.target
            response = self.session.get(target_url, timeout=self.timeout)
            headers = response.headers
            
            security_checks = {
                'Strict-Transport-Security': ('HSTS', 'MEDIUM', 'Implementar HSTS para forzar HTTPS'),
                'Content-Security-Policy': ('CSP', 'HIGH', 'Implementar CSP para prevenir XSS'),
                'X-Frame-Options': ('Clickjacking', 'MEDIUM', 'Agregar X-Frame-Options: DENY'),
                'X-Content-Type-Options': ('MIME Sniffing', 'LOW', 'Agregar X-Content-Type-Options: nosniff'),
                'Referrer-Policy': ('Referer Leak', 'LOW', 'Agregar Referrer-Policy')
            }
            
            for header, (name, severity, remediation) in security_checks.items():
                if header not in headers:
                    self.log_vuln(f"Header faltante: {header}", severity, f"No implementa {name}", remediation)
                else:
                    self.log_success(f"Header presente: {header}")
                    
            headers_file = os.path.join(self.subdirs['headers'], "security_headers.json")
            with open(headers_file, 'w') as f:
                json.dump(dict(headers), f, indent=2)
                
        except Exception as e:
            self.log_info(f"Error verificando headers: {str(e)[:50]}")
    
    def sensitive_files_scan(self):
        self.log_info("Buscando archivos sensibles reales...")
        
        sensitive = [
            '.env', '.git/config', 'backup.sql', 'config.php', 'wp-config.php',
            'phpinfo.php', 'debug.log', 'error_log', '.htaccess', '.aws/credentials',
            'robots.txt', '.gitignore', 'composer.json', 'package.json', 'Dockerfile'
        ]
        
        target_url = f"https://{self.target}" if not self.target.startswith(('http://', 'https://')) else self.target
        
        for file_name in sensitive:
            test_url = urljoin(target_url, file_name)
            try:
                response = self.session.get(test_url, timeout=self.timeout, allow_redirects=False)
                is_real, reason = self.is_real_file(test_url, response)
                
                if is_real:
                    self.log_vuln("Archivo sensible expuesto", "HIGH", f"Archivo {file_name} accesible públicamente", f"Restringir acceso a {file_name}", reason)
                    self.results['real_files_found'].append({'file': file_name, 'url': test_url})
                    
                    safe_filename = file_name.replace('/', '_')
                    content_file = os.path.join(self.subdirs['sensitive_files'], f"{safe_filename}_content.txt")
                    with open(content_file, 'w', encoding='utf-8') as f:
                        f.write(response.text[:5000])
                    self.log_success(f"Contenido guardado en: {content_file}")
                else:
                    self.log_info(f"Archivo {file_name} -> {reason}")
                    
            except Exception as e:
                self.log_info(f"Error verificando {file_name}: {str(e)[:50]}")
    
    def enumerate_technologies(self):
        self.log_info("Detectando tecnologías reales...")
        try:
            target_url = f"https://{self.target}" if not self.target.startswith(('http://', 'https://')) else self.target
            response = self.session.get(target_url, timeout=self.timeout)
            headers = response.headers
            
            server = headers.get('Server', 'No especificado')
            powered_by = headers.get('X-Powered-By', 'No especificado')
            
            techs = {
                'server': server,
                'backend': powered_by,
                'frameworks': [],
                'cms': []
            }
            
            if 'wp-content' in response.text:
                techs['cms'].append("WordPress")
            if 'Drupal' in response.text:
                techs['cms'].append("Drupal")
            if 'Joomla' in response.text:
                techs['cms'].append("Joomla")
            if 'laravel' in response.text.lower():
                techs['frameworks'].append("Laravel")
            if 'react' in response.text.lower():
                techs['frameworks'].append("React")
            if 'vue' in response.text.lower():
                techs['frameworks'].append("Vue.js")
            if 'cloudflare' in server.lower():
                techs['cdn'] = "Cloudflare"
            
            self.results['technologies'] = techs
            
            self.log_success(f"Servidor: {server}")
            if powered_by != 'No especificado':
                self.log_success(f"Backend: {powered_by}")
            if techs.get('cdn'):
                self.log_success(f"CDN: {techs['cdn']}")
            if techs['cms']:
                self.log_success(f"CMS detectado: {', '.join(techs['cms'])}")
            if techs['frameworks']:
                self.log_success(f"Frameworks: {', '.join(techs['frameworks'])}")
            
            tech_file = os.path.join(self.subdirs['technologies'], "technologies.json")
            with open(tech_file, 'w') as f:
                json.dump(techs, f, indent=2)
                
        except Exception as e:
            self.log_info(f"Error detectando tecnologías: {str(e)[:50]}")
    
    def check_security(self):
        self.log_info("Verificando protecciones de seguridad...")
        
        try:
            target_url = f"https://{self.target}" if not self.target.startswith(('http://', 'https://')) else self.target
            response = self.session.get(target_url, timeout=self.timeout)
            
            if 'cf-ray' in response.headers:
                self.log_success("Protegido por Cloudflare")
            
            if 'x-frame-options' in response.headers:
                self.log_success("Protegido contra Clickjacking")
            else:
                self.log_vuln("Clickjacking", "MEDIUM", "No protege contra Clickjacking", "Agregar X-Frame-Options: DENY")
            
            if 'x-content-type-options' in response.headers:
                self.log_success("Protegido contra MIME sniffing")
            else:
                self.log_vuln("MIME Sniffing", "LOW", "Vulnerable a MIME type sniffing", "Agregar X-Content-Type-Options: nosniff")
                
        except Exception as e:
            self.log_info(f"Error verificando seguridad: {str(e)[:50]}")
    
    def get_user_target(self):
        self.clear_screen()
        self.print_banner()
        print("\033[97m")
        
        width = self.get_terminal_width()
        if width > 100:
            width = 100
            
        print("╔" + "═" * (width - 2) + "╗")
        print("║" + " " * (width - 2) + "║")
        print("║" + "INGRESE LA URL O DOMINIO A ESCANEAR".center(width - 2) + "║")
        print("║" + "(ejemplo: ejemplo.com o https://ejemplo.com)".center(width - 2) + "║")
        print("║" + " " * (width - 2) + "║")
        print("╚" + "═" * (width - 2) + "╝")
        print()
        
        target_input = input("\033[91m┌─[\033[97mSCANNER@KALI\033[91m]\n└──╼ \033[97m$ \033[0m").strip()
        
        if not target_input:
            print("\033[91m┌─[ERROR]\n└──╼ No ingresó ningún objetivo\033[0m")
            sys.exit(1)
        
        self.target = target_input.replace('http://', '').replace('https://', '').split('/')[0]
        self.target_clean = self.target
        self.base_dir = f"logs/Web/{self.target_clean}"
        
        for key in self.subdirs:
            self.subdirs[key] = os.path.join(self.base_dir, key)
        
        for dir_path in self.subdirs.values():
            os.makedirs(dir_path, exist_ok=True)
        
        self.log_file = os.path.join(self.subdirs['logs'], "scan_log.txt")
        
    def run_full_scan(self):
        self.clear_screen()
        self.print_banner()
        
        print("\033[97m")
        width = self.get_terminal_width()
        if width > 100:
            width = 100
            
        print("╔" + "═" * (width - 2) + "╗")
        print("║" + f"🎯 OBJETIVO: {self.target}".center(width - 2) + "║")
        print("╚" + "═" * (width - 2) + "╝")
        print()
        
        self.log_success(f"Iniciando escaneo real a: {self.target}")
        self.log_info(f"📁 ID de escaneo: {self.scan_id}")
        self.log_info(f"💾 Resultados guardados en: {self.base_dir}")
        
        self.print_header("INICIANDO RECONOCIMIENTO", "─")
        
        ip = self.resolve_domain()
        if ip:
            self.scan_ports_basic(ip)
        
        self.print_header("ESCANEANDO SEGURIDAD WEB", "─")
        self.check_ssl_tls()
        self.enumerate_technologies()
        self.check_security_headers()
        self.check_security()
        self.sensitive_files_scan()
        
        self.generate_report()
    
    def generate_report(self):
        print()
        self.print_header("RESUMEN REAL DEL ESCANEO", "═")
        
        vulns = self.results['vulnerabilities']
        real_files = self.results['real_files_found']
        
        if vulns:
            print(f"\n\033[91m⚠️ Vulnerabilidades reales encontradas: {len(vulns)}\033[0m")
            for i, vuln in enumerate(vulns, 1):
                print(f"\n\033[91m{i}. [{vuln['severity']}] {vuln['name']}\033[0m")
                print(f"\033[97m   {vuln['description']}\033[0m")
                if vuln.get('evidence'):
                    print(f"\033[93m   Evidencia: {vuln['evidence'][:100]}\033[0m")
        else:
            print(f"\n\033[92m✅ No se encontraron vulnerabilidades reales\033[0m")
        
        if real_files:
            print(f"\n\033[91m📁 Archivos reales expuestos: {len(real_files)}\033[0m")
            for f in real_files:
                print(f"  ├─ {f['file']} → {f['url']}")
        
        if self.results['open_ports']:
            print(f"\n\033[97m🔌 Puertos abiertos: {len(self.results['open_ports'])}\033[0m")
            for port in self.results['open_ports'][:20]:
                print(f"  ├─ {port['protocol']}/{port['port']} → {port['service']}")
        
        report_file = os.path.join(self.subdirs['reports'], "full_report.json")
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=2)
        
        summary_file = os.path.join(self.subdirs['reports'], "summary.txt")
        with open(summary_file, 'w', encoding='utf-8') as f:
            f.write(f"SCAN SUMMARY - {self.scan_id}\n")
            f.write("═" * 50 + "\n")
            f.write(f"Target: {self.target}\n")
            f.write(f"IP: {self.target_ip if self.target_ip else 'N/A'}\n")
            f.write(f"Date: {self.results['scan_time']}\n")
            f.write(f"Real Vulnerabilities: {len(vulns)}\n")
            f.write(f"Real Exposed Files: {len(real_files)}\n")
            f.write(f"Open Ports: {len(self.results['open_ports'])}\n\n")
            
            if real_files:
                f.write("REAL EXPOSED FILES:\n")
                f.write("─" * 50 + "\n")
                for file_item in real_files:
                    f.write(f"\n  {file_item['file']}\n")
                    f.write(f"  URL: {file_item['url']}\n")
            
            if vulns:
                f.write("\nVULNERABILITIES:\n")
                f.write("─" * 50 + "\n")
                for vuln in vulns:
                    f.write(f"\n[{vuln['severity']}] {vuln['name']}\n")
                    f.write(f"  {vuln['description']}\n")
                    f.write(f"  Remedio: {vuln['remediation']}\n")
        
        print()
        self.print_header(f"📁 REPORTES GUARDADOS EN: {self.base_dir}", "═")
        print(f"\033[97m  ├─ Log principal: {self.log_file}")
        print(f"  ├─ Reporte completo: {report_file}")
        print(f"  └─ Resumen: {summary_file}\033[0m")
        self.print_header("ESCANEO REAL COMPLETADO", "═")

def main():
    scanner = AdvancedScanner("")
    scanner.get_user_target()
    scanner.run_full_scan()

if __name__ == "__main__":
    main()
