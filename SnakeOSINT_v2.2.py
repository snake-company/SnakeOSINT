import ipaddress
import json
import math
import re
import socket
import subprocess
import sys
import shutil
import ctypes
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

APP_NAME = 'Snake OSINT'
TIMEOUT = 8
UA = 'SnakeOSINT/2.0'


def resource_path(filename):
    """Resolve bundled resources for normal Python and PyInstaller builds."""
    base = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parent))
    return base / filename




def http_json(url, timeout=TIMEOUT):
    request = urllib.request.Request(
        url,
        headers={
            'User-Agent': UA,
            'Accept': 'application/json'
        }
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode('utf-8', errors='replace'))


def clean_domain(value):
    value = value.strip()

    if value.startswith(('http://', 'https://')):
        value = urllib.parse.urlparse(value).hostname or ''

    value = value.split('/')[0].strip('.').lower()

    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError:
        raise ValueError('Invalid domain name.')

    if not value or ' ' in value or len(value) > 253:
        raise ValueError('Enter a valid domain.')

    if not re.fullmatch(
        r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',
        value
    ):
        raise ValueError('Invalid domain format.')

    return value


def domain_lookup(value):
    domain = clean_domain(value)

    result = {
        'domain': domain,
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'intelligence': {}
    }

    dns_data = {}

    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = TIMEOUT

        record_types = [
            'A', 'AAAA', 'MX', 'NS',
            'TXT', 'CNAME', 'SOA', 'CAA'
        ]

        for record_type in record_types:
            try:
                answer = resolver.resolve(
                    domain,
                    record_type,
                    raise_on_no_answer=False
                )

                if answer.rrset:
                    dns_data[record_type] = [
                        record.to_text() for record in answer
                    ]
                else:
                    dns_data[record_type] = []

            except Exception as exc:
                dns_data[record_type] = []
                dns_data.setdefault('errors', {})[record_type] = str(exc)

    except ImportError:
        try:
            dns_data['A'] = sorted({
                item[4][0]
                for item in socket.getaddrinfo(
                    domain, None, socket.AF_INET
                )
            })
        except socket.gaierror:
            dns_data['A'] = []

        try:
            dns_data['AAAA'] = sorted({
                item[4][0]
                for item in socket.getaddrinfo(
                    domain, None, socket.AF_INET6
                )
            })
        except socket.gaierror:
            dns_data['AAAA'] = []

        dns_data['note'] = 'Install dnspython for additional DNS records.'

    result['dns'] = dns_data

    ipv4 = []
    ipv6 = []

    try:
        ipv4 = sorted({
            item[4][0]
            for item in socket.getaddrinfo(
                domain, None, socket.AF_INET
            )
        })
    except socket.gaierror:
        pass

    try:
        ipv6 = sorted({
            item[4][0]
            for item in socket.getaddrinfo(
                domain, None, socket.AF_INET6
            )
        })
    except socket.gaierror:
        pass

    result['ip_addresses'] = {
        'ipv4': ipv4,
        'ipv6': ipv6
    }

    http_data = {}

    for scheme in ('https', 'http'):
        url = f'{scheme}://{domain}'

        request = urllib.request.Request(
            url,
            headers={'User-Agent': UA},
            method='HEAD'
        )

        started = time.perf_counter()

        try:
            with urllib.request.urlopen(
                request,
                timeout=TIMEOUT
            ) as response:

                headers = dict(response.headers)

                security_headers = [
                    'Strict-Transport-Security',
                    'Content-Security-Policy',
                    'X-Frame-Options',
                    'X-Content-Type-Options',
                    'Referrer-Policy',
                    'Permissions-Policy'
                ]

                http_data[scheme] = {
                    'status': response.status,
                    'final_url': response.geturl(),
                    'server': headers.get('Server'),
                    'content_type': headers.get('Content-Type'),
                    'content_length': headers.get('Content-Length'),
                    'last_modified': headers.get('Last-Modified'),
                    'redirected': response.geturl() != url,
                    'response_time_ms': round(
                        (time.perf_counter() - started) * 1000,
                        2
                    ),
                    'response_headers': headers,
                    'security_headers': {
                        name: headers.get(name)
                        for name in security_headers
                    }
                }

        except urllib.error.HTTPError as exc:
            http_data[scheme] = {
                'status': exc.code,
                'final_url': exc.geturl(),
                'response_time_ms': round(
                    (time.perf_counter() - started) * 1000,
                    2
                ),
                'error': str(exc)
            }

        except Exception as exc:
            http_data[scheme] = {
                'response_time_ms': round(
                    (time.perf_counter() - started) * 1000,
                    2
                ),
                'error': str(exc)
            }

    result['http'] = http_data

    provider_signals = []

    for scheme_data in http_data.values():
        server_value = str(
            scheme_data.get('server') or ''
        ).lower()

        header_values = ' '.join(
            str(k) + ':' + str(v)
            for k, v in scheme_data.get(
                'response_headers', {}
            ).items()
        ).lower()

        if (
            'cloudflare' in server_value
            or 'cf-ray' in header_values
            or 'cloudflare' in header_values
        ):
            provider_signals.append('Cloudflare indicators')

        if 'akamai' in server_value or 'akamai' in header_values:
            provider_signals.append('Akamai indicators')

        if (
            'cloudfront' in server_value
            or 'cloudfront' in header_values
        ):
            provider_signals.append(
                'Amazon CloudFront indicators'
            )

        if 'fastly' in server_value or 'fastly' in header_values:
            provider_signals.append('Fastly indicators')

    result['infrastructure_hints'] = {
        'detected_provider_indicators': sorted(
            set(provider_signals)
        ),
        'confidence': (
            'Indicative only; headers can be hidden, changed or proxied.'
        )
    }

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443),
            timeout=TIMEOUT
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=domain
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                result['ssl'] = {
                    'version': secure_socket.version(),
                    'cipher': secure_socket.cipher(),
                    'subject': certificate.get('subject'),
                    'issuer': certificate.get('issuer'),
                    'valid_from': certificate.get('notBefore'),
                    'valid_until': certificate.get('notAfter'),
                    'serial_number': certificate.get('serialNumber'),
                    'subject_alt_names': certificate.get(
                        'subjectAltName'
                    )
                }

    except Exception as exc:
        result['ssl'] = {'error': str(exc)}

    try:
        rdap = http_json(
            'https://rdap.org/domain/' +
            urllib.parse.quote(domain)
        )

        events = {}

        for event in rdap.get('events', []):
            events[event.get('eventAction', 'unknown')] = (
                event.get('eventDate')
            )

        nameservers = [
            item.get('ldhName')
            for item in rdap.get('nameservers', [])
        ]

        result['registration'] = {
            'handle': rdap.get('handle'),
            'ldh_name': rdap.get('ldhName'),
            'status': rdap.get('status'),
            'events': events,
            'nameservers': nameservers,
            'entities': rdap.get('entities'),
            'rdap_conformance': rdap.get('rdapConformance')
        }

    except Exception as exc:
        result['registration'] = {'note': str(exc)}

    result['intelligence'] = {
        'has_ipv4': bool(ipv4),
        'has_ipv6': bool(ipv6),
        'has_dns': bool(dns_data),
        'https_available': (
            http_data.get('https', {}).get('status') is not None
        ),
        'ssl_available': 'error' not in result['ssl'],
        'information_source': [
            'DNS',
            'HTTP response headers and timing',
            'TLS certificate',
            'RDAP'
        ],
        'provider_indicators_found': bool(provider_signals)
    }

    result['limitations'] = (
        'Results depend on public DNS, RDAP and HTTP services. '
        'Missing data does not prove that a service does not exist.'
    )

    return result


def ip_lookup(value):
    value = value.strip()

    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        try:
            value = socket.gethostbyname(value)
            ip = ipaddress.ip_address(value)
        except Exception:
            raise ValueError('Invalid IP address.')

    result = {
        'ip': str(ip),
        'version': ip.version,
        'is_global': ip.is_global,
        'is_private': ip.is_private,
        'is_loopback': ip.is_loopback,
        'is_multicast': ip.is_multicast,
        'is_reserved': ip.is_reserved,
        'is_link_local': ip.is_link_local,
        'is_unspecified': ip.is_unspecified
    }

    if ip.is_global:
        try:
            result['geolocation'] = http_json(
                'https://ipwho.is/' + urllib.parse.quote(str(ip))
            )
        except Exception as exc:
            result['geolocation_error'] = str(exc)

    return result


def dns_lookup(value):
    domain = clean_domain(value)
    result = {'domain': domain, 'records': {}}

    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = TIMEOUT

        for record_type in (
            'A', 'AAAA', 'MX', 'NS',
            'TXT', 'CNAME', 'SOA', 'CAA'
        ):
            try:
                answer = resolver.resolve(
                    domain,
                    record_type,
                    raise_on_no_answer=False
                )

                result['records'][record_type] = (
                    [x.to_text() for x in answer]
                    if answer.rrset else []
                )

            except Exception as exc:
                result['records'][record_type] = []
                result.setdefault('errors', {})[
                    record_type
                ] = str(exc)

    except ImportError:
        result['note'] = (
            'Install dnspython: pip install dnspython'
        )

        try:
            result['records']['A'] = [
                item[4][0]
                for item in socket.getaddrinfo(
                    domain, None, socket.AF_INET
                )
            ]
        except socket.gaierror:
            result['records']['A'] = []

    return result


def email_lookup(value):
    address = value.strip()

    pattern = (
        r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$"
    )

    match = re.fullmatch(pattern, address)

    if not match:
        raise ValueError('Invalid email format.')

    domain = match.group(1).lower()

    result = {
        'email': address,
        'format_valid': True,
        'domain': domain
    }

    try:
        import dns.resolver

        mx = dns.resolver.resolve(
            domain,
            'MX',
            lifetime=TIMEOUT
        )

        result['mx_records'] = [
            item.to_text() for item in mx
        ]

    except ImportError:
        result['note'] = (
            'Install dnspython to check MX records.'
        )

    except Exception as exc:
        result['mx_error'] = str(exc)

    result['limitation'] = (
        'This does not verify mailbox existence or ownership.'
    )

    return result


def username_lookup(value):
    username = value.strip().lstrip('@')

    if not re.fullmatch(
        r'[A-Za-z0-9_.-]{1,40}',
        username
    ):
        raise ValueError('Invalid username.')

    sites = {
        'GitHub': f'https://github.com/{username}',
        'GitLab': f'https://gitlab.com/{username}',
        'Reddit': f'https://www.reddit.com/user/{username}/',
        'Keybase': f'https://keybase.io/{username}',
        'Medium': f'https://medium.com/@{username}'
    }

    results = {}

    for name, url in sites.items():
        request = urllib.request.Request(
            url,
            headers={'User-Agent': UA},
            method='HEAD'
        )

        try:
            with urllib.request.urlopen(
                request,
                timeout=TIMEOUT
            ) as response:

                results[name] = {
                    'url': url,
                    'status': response.status,
                    'reachable': True
                }

        except urllib.error.HTTPError as exc:
            results[name] = {
                'url': url,
                'status': exc.code,
                'reachable': exc.code < 400
            }

        except Exception as exc:
            results[name] = {
                'url': url,
                'error': str(exc),
                'reachable': None
            }

    return {
        'username': username,
        'results': results,
        'note': 'Reachability does not prove account ownership.'
    }


def whois_lookup(value):
    domain = clean_domain(value)

    try:
        import whois
    except ImportError:
        raise RuntimeError(
            'Install python-whois: pip install python-whois'
        )

    data = whois.whois(domain)
    output = {}

    for key, val in data.items():
        if val is not None:
            output[key] = (
                [str(x) for x in val]
                if isinstance(val, (list, tuple))
                else str(val)
            )

    return {
        'domain': domain,
        'whois': output
    }


def url_analyze(value):
    raw = value.strip()

    candidate = (
        raw if '://' in raw
        else 'https://' + raw
    )

    parsed = urllib.parse.urlsplit(candidate)

    if not parsed.hostname:
        raise ValueError('Invalid URL.')

    try:
        port = parsed.port
    except ValueError:
        raise ValueError('Invalid URL port.')

    return {
        'input': raw,
        'scheme': parsed.scheme,
        'hostname': parsed.hostname,
        'port': port,
        'path': parsed.path or '/',
        'query': urllib.parse.parse_qs(
            parsed.query,
            keep_blank_values=True
        ),
        'fragment': parsed.fragment,
        'username': parsed.username,
        'password_present': parsed.password is not None,
        'note': 'Local URL parsing only.'
    }


def metadata_lookup(path):
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS
    except ImportError:
        raise RuntimeError(
            'Install Pillow: pip install Pillow'
        )

    with Image.open(path) as image:
        result = {
            'file': str(path),
            'format': image.format,
            'size': list(image.size),
            'mode': image.mode,
            'width': image.width,
            'height': image.height
        }

        try:
            result['exif'] = {
                TAGS.get(key, str(key)): str(value)
                for key, value in image.getexif().items()
            }
        except Exception as exc:
            result['exif_error'] = str(exc)

    return result


class SnakeOSINT(tk.Tk):

    def __init__(self):
        if sys.platform.startswith('win'):
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                    'SnakeCompany.SnakeOSINT'
                )
            except (AttributeError, OSError):
                pass

        super().__init__()

        self.title(
            'Snake OSINT — Snake Company'
        )

        self._set_window_icon()

        self.geometry('940x680')
        self.minsize(720, 520)
        self.configure(bg='#080d0b')

        self.last_result = None
        self._busy = False
        self._snake_phase = 0
        self._animation_generation = 0
        self._paste_pending = False

        self.inputs = {}
        self.outputs = {}

        self._style()
        self._build()
        self._bind_clipboard_shortcuts()

    def _set_window_icon(self):
        """Apply the product icon to the window and Windows taskbar."""
        icon_path = resource_path('SnakeOSINT.ico')

        if icon_path.is_file():
            try:
                self.iconbitmap(default=str(icon_path))
            except tk.TclError:
                pass

            # Keep a PhotoImage reference for Tk platforms that use iconphoto.
            try:
                self._window_icon_image = tk.PhotoImage(file=str(icon_path))
                self.iconphoto(True, self._window_icon_image)
            except (tk.TclError, RuntimeError):
                pass

    def _button(self, parent, **kwargs):
        """Create a native Tk button with explicit colors for reliable captions."""
        return tk.Button(
            parent,
            bg='#142019',
            fg='#62e68a',
            activebackground='#203528',
            activeforeground='#a4ffb8',
            disabledforeground='#82988a',
            relief='raised',
            overrelief='raised',
            bd=1,
            highlightthickness=1,
            highlightbackground='#28543a',
            highlightcolor='#62e68a',
            font=('Segoe UI', 9, 'bold'),
            padx=12,
            pady=6,
            takefocus=True,
            **kwargs
        )

    def _style(self):
        style = ttk.Style(self)

        try:
            style.theme_use('clam')
        except tk.TclError:
            pass

        bg = '#080d0b'
        panel = '#101914'
        green = '#62e68a'
        text = '#dce9df'
        muted = '#82988a'

        self.configure(bg=bg)

        style.configure(
            'TFrame',
            background=bg
        )

        style.configure(
            'TLabel',
            background=bg,
            foreground=text,
            font=('Segoe UI', 10)
        )

        style.configure(
            'Title.TLabel',
            background=bg,
            foreground=green,
            font=('Segoe UI', 22, 'bold')
        )

        style.configure(
            'Company.TLabel',
            background=bg,
            foreground='#62e68a',
            font=('Segoe UI', 12, 'bold')
        )

        style.configure(
            'Muted.TLabel',
            background=bg,
            foreground=muted,
            font=('Segoe UI', 9)
        )

        style.configure(
            'Status.TLabel',
            background=panel,
            foreground=green,
            font=('Consolas', 10, 'bold')
        )

        # Use a dedicated style so button captions remain readable across
        # Windows themes and all interaction states.
        style.configure(
            'TButton',
            background='#142019',
            foreground='#62e68a',
            bordercolor='#28543a',
            darkcolor='#101914',
            lightcolor='#203528',
            relief='raised',
            borderwidth=1,
            padding=(12, 8),
            anchor='center',
            justify='center',
            font=('Segoe UI', 9, 'bold')
        )

        style.map(
            'TButton',
            background=[
                ('disabled', '#101914'),
                ('pressed', '#1a2b20'),
                ('active', '#203528')
            ],
            foreground=[
                ('disabled', '#82988a'),
                ('pressed', '#a4ffb8'),
                ('active', '#a4ffb8'),
                ('!disabled', '#62e68a')
            ],
            bordercolor=[
                ('focus', '#62e68a'),
                ('!focus', '#28543a')
            ]
        )

        style.configure(
            'TEntry',
            fieldbackground='#0d1510',
            foreground=text,
            insertcolor=green,
            padding=7
        )

        style.configure(
            'TNotebook',
            background=bg,
            borderwidth=0
        )

        style.configure(
            'TNotebook.Tab',
            background=panel,
            foreground=muted,
            padding=(15, 9),
            font=('Segoe UI', 9, 'bold')
        )

        style.map(
            'TNotebook.Tab',
            background=[
                ('selected', '#1b2b20'),
                ('active', '#17251b')
            ],
            foreground=[
                ('selected', green),
                ('active', text)
            ]
        )

    def _build(self):
        head = ttk.Frame(
            self,
            padding=(20, 16, 20, 10)
        )

        head.pack(fill='x')

        ttk.Label(
            head,
            text='SNAKE OSINT',
            style='Title.TLabel'
        ).pack(anchor='w')

        brand_row = ttk.Frame(head)
        brand_row.pack(anchor='w', pady=(2, 0))

        ttk.Label(
            brand_row,
            text='SNAKE COMPANY',
            style='Company.TLabel'
        ).pack(side='left')

        ttk.Label(
            brand_row,
            text='  /  v2.0',
            style='Muted.TLabel'
        ).pack(side='left')

        activity = tk.Frame(
            self,
            bg='#101914',
            highlightthickness=1,
            highlightbackground='#203729'
        )

        activity.pack(
            fill='x',
            padx=18,
            pady=(3, 8)
        )

        self.snake_canvas = tk.Canvas(
            activity,
            width=150,
            height=42,
            bg='#101914',
            highlightthickness=0
        )

        self.snake_canvas.pack(
            side='left',
            padx=(10, 4),
            pady=4
        )

        self.status_label = ttk.Label(
            activity,
            text='READY / Waiting for a task',
            style='Status.TLabel'
        )

        self.status_label.pack(
            side='left',
            padx=8
        )

        self._draw_snake(False)

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(
            fill='both',
            expand=True,
            padx=18,
            pady=8
        )

        configs = [
            ('Domain', 'Domain or URL', domain_lookup),
            ('IP', 'IP address or hostname', ip_lookup),
            ('DNS', 'Domain', dns_lookup),
            ('Email', 'Email address', email_lookup),
            ('Username', 'Username', username_lookup),
            ('WHOIS', 'Domain', whois_lookup),
            ('URL Parse', 'URL or domain', url_analyze)
        ]

        for name, prompt, function in configs:
            self._lookup_tab(
                name,
                prompt,
                function
            )

        meta = ttk.Frame(
            self.tabs,
            padding=16
        )

        self.tabs.add(
            meta,
            text='Metadata'
        )

        ttk.Label(
            meta,
            text='Extract image metadata locally.',
            style='Muted.TLabel'
        ).pack(anchor='w')

        self._button(
            meta,
            text='Choose image...',
            command=self._choose_image
        ).pack(
            anchor='w',
            pady=12
        )

        self.outputs['Metadata'] = self._text_area(meta)

        self._button(
            meta,
            text='Copy output',
            command=lambda: self._copy_output('Metadata')
        ).pack(
            anchor='e',
            pady=8
        )

        foot = ttk.Frame(
            self,
            padding=(18, 5, 18, 14)
        )

        foot.pack(fill='x')

        ttk.Label(
            foot,
            text='USE RESPONSIBLY / Authorized research only',
            style='Muted.TLabel'
        ).pack(side='left')

        self._button(
            foot,
            text='Export JSON report',
            command=self._export
        ).pack(side='right')

    def _lookup_tab(self, name, prompt, function):
        frame = ttk.Frame(
            self.tabs,
            padding=16
        )

        self.tabs.add(frame, text=name)

        ttk.Label(
            frame,
            text=prompt,
            style='Muted.TLabel'
        ).pack(anchor='w')

        row = ttk.Frame(frame)
        row.pack(fill='x', pady=(6, 8))

        entry = ttk.Entry(row)
        entry.pack(
            side='left',
            fill='x',
            expand=True,
            ipady=5
        )

        self.inputs[name] = entry

        self._button(
            row,
            text='Paste',
            command=lambda e=entry: self._paste_into(e)
        ).pack(side='left', padx=6)

        self._button(
            row,
            text='Run lookup',
            command=lambda: self._run(
                name,
                function,
                entry.get()
            )
        ).pack(side='left')

        self.outputs[name] = self._text_area(frame)

        actions = ttk.Frame(frame)
        actions.pack(fill='x', pady=8)

        self._button(
            actions,
            text='Copy output',
            command=lambda n=name: self._copy_output(n)
        ).pack(side='right')

        self._button(
            actions,
            text='Clear',
            command=lambda n=name: self._clear_output(n)
        ).pack(
            side='right',
            padx=6
        )

    def _text_area(self, parent):
        wrap = ttk.Frame(parent)

        wrap.pack(
            fill='both',
            expand=True,
            pady=(8, 0)
        )

        text = tk.Text(
            wrap,
            wrap='word',
            bg='#0b120d',
            fg='#cfe6d4',
            insertbackground='#62e68a',
            selectbackground='#28543a',
            relief='flat',
            padx=14,
            pady=12,
            font=('Consolas', 11),
            highlightthickness=1,
            highlightbackground='#203729'
        )

        scrollbar = ttk.Scrollbar(
            wrap,
            command=text.yview
        )

        text.configure(
            yscrollcommand=scrollbar.set
        )

        text.pack(
            side='left',
            fill='both',
            expand=True
        )

        scrollbar.pack(
            side='right',
            fill='y'
        )

        return text

    def _draw_snake(self, moving):
        canvas = self.snake_canvas
        canvas.delete('all')

        phase = (
            self._snake_phase * 0.42
            if moving else 0
        )

        points = []

        for index in range(13):
            x = 15 + index * 7.1

            wave = math.sin(
                index * 0.43 + phase
            ) * (4.2 if moving else 2.4)

            y = 21 + wave
            points.extend((x, y))

        canvas.create_line(
            points,
            fill='#176b38',
            width=12,
            smooth=True,
            capstyle=tk.ROUND
        )

        canvas.create_line(
            points,
            fill='#39c96b',
            width=8,
            smooth=True,
            capstyle=tk.ROUND
        )

        canvas.create_line(
            points,
            fill='#8cffaa',
            width=2,
            smooth=True
        )

        head_x = 108

        head_y = (
            21 + math.sin(12 * 0.43 + phase)
            * (4.2 if moving else 2.4)
        )

        canvas.create_oval(
            head_x - 8,
            head_y - 8,
            head_x + 9,
            head_y + 7,
            fill='#62e68a',
            outline='#a4ffb8'
        )

        canvas.create_oval(
            head_x + 2,
            head_y - 3,
            head_x + 5,
            head_y,
            fill='#07100a',
            outline=''
        )

        if moving and self._snake_phase % 4 in (0, 1):
            canvas.create_line(
                head_x + 8,
                head_y + 2,
                head_x + 17,
                head_y + 3,
                fill='#ff6685',
                width=2
            )

    def _animate_snake(self, generation):
        if (
            not self._busy
            or generation != self._animation_generation
        ):
            return

        self._snake_phase += 1
        self._draw_snake(True)

        self.after(
            130,
            lambda: self._animate_snake(generation)
        )

    def _start_activity(self, message):
        self._busy = True
        self._animation_generation += 1

        self.status_label.configure(
            text='RUNNING / ' + message
        )

        self._animate_snake(
            self._animation_generation
        )

    def _stop_activity(self, message='COMPLETE'):
        self._busy = False
        self._animation_generation += 1

        self._draw_snake(False)

        self.status_label.configure(
            text=message
        )

    def _clipboard_command(self, action, content=''):
        if sys.platform.startswith('win'):
            if action == 'write':
                command = [
                    'powershell',
                    '-NoProfile',
                    '-NonInteractive',
                    '-Command',
                    'Set-Clipboard -Value ([Console]::In.ReadToEnd())'
                ]
            else:
                command = [
                    'powershell',
                    '-NoProfile',
                    '-NonInteractive',
                    '-Command',
                    'Get-Clipboard -Raw'
                ]

            result = subprocess.run(
                command,
                input=content if action == 'write' else None,
                capture_output=True,
                text=True,
                timeout=4,
                encoding='utf-8',
                errors='replace'
            )

        elif sys.platform == 'darwin':
            command = (
                ['pbcopy']
                if action == 'write'
                else ['pbpaste']
            )

            result = subprocess.run(
                command,
                input=content if action == 'write' else None,
                capture_output=True,
                text=True,
                timeout=4,
                encoding='utf-8',
                errors='replace'
            )

        else:
            if action == 'write':
                if shutil.which('wl-copy'):
                    command = ['wl-copy']
                elif shutil.which('xclip'):
                    command = [
                        'xclip',
                        '-selection',
                        'clipboard'
                    ]
                elif shutil.which('xsel'):
                    command = [
                        'xsel',
                        '--clipboard',
                        '--input'
                    ]
                else:
                    raise RuntimeError(
                        'Clipboard utility not found. '
                        'Install wl-clipboard or xclip.'
                    )

            elif shutil.which('wl-paste'):
                command = [
                    'wl-paste',
                    '--no-newline'
                ]

            elif shutil.which('xclip'):
                command = [
                    'xclip',
                    '-selection',
                    'clipboard',
                    '-o'
                ]

            elif shutil.which('xsel'):
                command = [
                    'xsel',
                    '--clipboard',
                    '--output'
                ]

            else:
                raise RuntimeError(
                    'Clipboard utility not found. '
                    'Install wl-clipboard or xclip.'
                )

            result = subprocess.run(
                command,
                input=content if action == 'write' else None,
                capture_output=True,
                text=True,
                timeout=4,
                encoding='utf-8',
                errors='replace'
            )

        if result.returncode != 0:
            raise RuntimeError(
                (result.stderr or 'Clipboard operation failed').strip()
            )

        return (
            result.stdout
            if action == 'read'
            else None
        )

    def _set_clipboard(self, content):
        def worker():
            try:
                self._clipboard_command(
                    'write',
                    content
                )

                self.after(
                    0,
                    lambda: self.status_label.configure(
                        text='COPIED / Clipboard updated'
                    )
                )

            except Exception as exc:
                self.after(
                    0,
                    lambda error=str(exc): messagebox.showerror(
                        'Clipboard error',
                        error
                    )
                )

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    def _copy_selection(self, widget):
        try:
            if isinstance(widget, tk.Text):
                if not widget.tag_ranges('sel'):
                    return

                content = widget.get(
                    'sel.first',
                    'sel.last'
                )

            else:
                if not widget.selection_present():
                    return

                content = widget.selection_get()

            self._set_clipboard(content)

        except tk.TclError:
            return

    def _cut_selection(self, widget):
        try:
            if isinstance(widget, tk.Text):
                if not widget.tag_ranges('sel'):
                    return

                content = widget.get(
                    'sel.first',
                    'sel.last'
                )

                widget.delete(
                    'sel.first',
                    'sel.last'
                )

            else:
                if not widget.selection_present():
                    return

                content = widget.selection_get()

                widget.delete(
                    'sel.first',
                    'sel.last'
                )

            self._set_clipboard(content)

        except tk.TclError:
            return

    def _paste_into(self, widget):
        if self._paste_pending:
            return 'break'

        self._paste_pending = True

        def worker():
            try:
                content = self._clipboard_command('read')

                if len(content) > 1000000:
                    raise ValueError(
                        'Clipboard text exceeds 1 MB.'
                    )

                error = None

            except Exception as exc:
                content = ''
                error = str(exc)

            def finish():
                self._paste_pending = False

                try:
                    if error:
                        messagebox.showinfo(
                            'Clipboard',
                            error or 'Clipboard is empty or unavailable.'
                        )
                        return

                    if isinstance(widget, tk.Text):
                        if widget.tag_ranges('sel'):
                            widget.delete(
                                'sel.first',
                                'sel.last'
                            )

                        widget.insert(
                            'insert',
                            content
                        )

                    else:
                        if widget.selection_present():
                            widget.delete(
                                'sel.first',
                                'sel.last'
                            )

                        widget.insert(
                            'insert',
                            content
                        )

                    widget.focus_set()

                except tk.TclError:
                    pass

            try:
                self.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

        return 'break'

    def _select_all(self, widget):
        if isinstance(widget, tk.Text):
            widget.tag_add(
                'sel',
                '1.0',
                'end-1c'
            )
        else:
            widget.select_range(0, 'end')
            widget.icursor('end')

        return 'break'

    def _show_context_menu(self, event):
        widget = event.widget
        widget.focus_set()

        menu = tk.Menu(
            self,
            tearoff=0
        )

        menu.add_command(
            label='Cut',
            command=lambda: self._cut_selection(widget)
        )

        menu.add_command(
            label='Copy',
            command=lambda: self._copy_selection(widget)
        )

        menu.add_command(
            label='Paste',
            command=lambda: self._paste_into(widget)
        )

        menu.add_separator()

        menu.add_command(
            label='Select All',
            command=lambda: self._select_all(widget)
        )

        try:
            menu.tk_popup(
                event.x_root,
                event.y_root
            )
        finally:
            menu.grab_release()

        return 'break'

    def _bind_clipboard_shortcuts(self):
        widgets = (
            list(self.inputs.values())
            + list(self.outputs.values())
        )

        for widget in widgets:
            widget.bind(
                '<Control-c>',
                lambda e, w=widget: (
                    self._copy_selection(w),
                    'break'
                )[1]
            )

            widget.bind(
                '<Control-C>',
                lambda e, w=widget: (
                    self._copy_selection(w),
                    'break'
                )[1]
            )

            widget.bind(
                '<Control-x>',
                lambda e, w=widget: (
                    self._cut_selection(w),
                    'break'
                )[1]
            )

            widget.bind(
                '<Control-X>',
                lambda e, w=widget: (
                    self._cut_selection(w),
                    'break'
                )[1]
            )

            widget.bind(
                '<Control-v>',
                lambda e, w=widget: self._paste_into(w)
            )

            widget.bind(
                '<Control-V>',
                lambda e, w=widget: self._paste_into(w)
            )

            widget.bind(
                '<Shift-Insert>',
                lambda e, w=widget: self._paste_into(w)
            )

            widget.bind(
                '<Control-a>',
                lambda e, w=widget: self._select_all(w)
            )

            widget.bind(
                '<Control-A>',
                lambda e, w=widget: self._select_all(w)
            )

            widget.bind(
                '<Command-c>',
                lambda e, w=widget: (
                    self._copy_selection(w),
                    'break'
                )[1]
            )

            widget.bind(
                '<Command-v>',
                lambda e, w=widget: self._paste_into(w)
            )

            widget.bind(
                '<Command-x>',
                lambda e, w=widget: (
                    self._cut_selection(w),
                    'break'
                )[1]
            )

            widget.bind(
                '<Command-a>',
                lambda e, w=widget: self._select_all(w)
            )

            widget.bind(
                '<Button-3>',
                self._show_context_menu
            )

    def _copy_output(self, tab_name):
        widget = self.outputs.get(tab_name)

        if widget is None:
            return

        content = widget.get(
            '1.0',
            'end-1c'
        )

        if not content.strip():
            messagebox.showinfo(
                'Nothing to copy',
                'There is no output.'
            )
            return

        self._set_clipboard(content)

        self.status_label.configure(
            text='COPIED / Output copied'
        )

    def _clear_output(self, tab_name):
        widget = self.outputs.get(tab_name)

        if widget:
            widget.delete('1.0', 'end')

            self.status_label.configure(
                text='READY / Output cleared'
            )

    def _display(self, tab_name, data):
        self.last_result = data

        output = self.outputs[tab_name]
        output.delete('1.0', 'end')

        rendered = json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
            default=str
        )

        output.insert(
            '1.0',
            rendered
        )

        output.tag_configure(
            'json_key',
            foreground='#80bfff'
        )

        output.tag_configure(
            'json_string',
            foreground='#b8e6c1'
        )

        output.tag_configure(
            'json_number',
            foreground='#d7b5ff'
        )

        output.tag_configure(
            'json_boolean',
            foreground='#62e68a'
        )

        output.tag_configure(
            'json_null',
            foreground='#ff7474'
        )

        output.tag_configure(
            'json_warning',
            foreground='#ffd166'
        )

        for match in re.finditer(
            r'"(?:\\.|[^"\\])*"(?=\s*:)',
            rendered
        ):
            output.tag_add(
                'json_key',
                f'1.0+{match.start()}c',
                f'1.0+{match.end()}c'
            )

        for match in re.finditer(
            r'(?<!:)"(?:\\.|[^"\\])*"',
            rendered
        ):
            output.tag_add(
                'json_string',
                f'1.0+{match.start()}c',
                f'1.0+{match.end()}c'
            )

        for match in re.finditer(
            r'\b(?:true|false)\b',
            rendered
        ):
            output.tag_add(
                'json_boolean',
                f'1.0+{match.start()}c',
                f'1.0+{match.end()}c'
            )

        for match in re.finditer(
            r'\bnull\b',
            rendered
        ):
            output.tag_add(
                'json_null',
                f'1.0+{match.start()}c',
                f'1.0+{match.end()}c'
            )

        for match in re.finditer(
            r'\b\d+(?:\.\d+)?\b',
            rendered
        ):
            output.tag_add(
                'json_number',
                f'1.0+{match.start()}c',
                f'1.0+{match.end()}c'
            )

        for match in re.finditer(
            r'"(?:error|note|limitations?)"\s*:',
            rendered,
            re.I
        ):
            output.tag_add(
                'json_warning',
                f'1.0+{match.start()}c',
                f'1.0+{match.end()}c'
            )

    def _run(self, tab_name, function, value):
        if not value.strip():
            messagebox.showwarning(
                'Input required',
                'Enter a value first.'
            )
            return

        output = self.outputs[tab_name]
        output.delete('1.0', 'end')

        output.insert(
            'end',
            '>> TASK STARTED\n>> Please wait...'
        )

        self._start_activity(
            tab_name + ' lookup'
        )

        def worker():
            try:
                result = function(value)
            except Exception as exc:
                result = {'error': str(exc)}

            self.after(
                0,
                lambda: self._finish_lookup(
                    tab_name,
                    result
                )
            )

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    def _finish_lookup(self, tab_name, result):
        self._display(
            tab_name,
            result
        )

        if isinstance(result, dict) and 'error' in result:
            self._stop_activity(
                'ERROR / ' + str(result['error'])[:80]
            )
        else:
            self._stop_activity(
                'COMPLETE / ' + tab_name + ' results ready'
            )

    def _choose_image(self):
        path = filedialog.askopenfilename(
            title='Choose an image',
            filetypes=[
                ('Image files', '*.jpg *.jpeg *.tif *.tiff *.png'),
                ('All files', '*.*')
            ]
        )

        if not path:
            return

        self._start_activity(
            'Extracting metadata'
        )

        def worker():
            try:
                result = metadata_lookup(path)
            except Exception as exc:
                result = {'error': str(exc)}

            self.after(
                0,
                lambda: self._finish_lookup(
                    'Metadata',
                    result
                )
            )

        threading.Thread(
            target=worker,
            daemon=True
        ).start()

    def _export(self):
        if self.last_result is None:
            messagebox.showinfo(
                'No report',
                'Run a lookup first.'
            )
            return

        path = filedialog.asksaveasfilename(
            defaultextension='.json',
            initialfile='snake_osint_report.json',
            filetypes=[
                ('JSON file', '*.json')
            ]
        )

        if not path:
            return

        try:
            Path(path).write_text(
                json.dumps(
                    self.last_result,
                    indent=2,
                    ensure_ascii=False,
                    default=str
                ),
                encoding='utf-8'
            )

            messagebox.showinfo(
                'Saved',
                f'Report saved to:\n{path}'
            )

        except OSError as exc:
            messagebox.showerror(
                'Save failed',
                str(exc)
            )


if __name__ == '__main__':
    app = SnakeOSINT()
    app.mainloop()