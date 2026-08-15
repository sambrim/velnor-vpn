# Velnor VPN

A lightweight, self-hosted VPN service built with WireGuard and PHP. End-to-end encrypted. No logs. No tracking. Privacy by design.

## Features

- **End-to-End Encrypted** — All traffic encrypted with WireGuard's modern cryptography
- **Secure Authentication** — CSRF protection, brute-force throttling, Argon2id password hashing
- **Norway-Based** — Servers hosted in Norway, subject to GDPR and Norwegian privacy law
- **No Logs** — We keep no records of your activity or IP history
- **Session Management** — Fingerprinted sessions, automatic timeout, secure cookies
- **Admin Dashboard** — Manage users, view sign-in logs, reset passwords

## Tech Stack

- **Backend:** PHP 8.5 (no frameworks)
- **VPN:** WireGuard
- **Database:** MySQL 8.0+
- **Web Server:** Nginx
- **SSL:** Let's Encrypt (auto-renewing)
- **Authentication:** Prepared statements, CSRF tokens, argon2id hashing

## Architecture

```
/var/www/velnor.no/
├── app/                    # Application code (outside web root)
│   ├── bootstrap.php       # Entry point
│   ├── config.php          # Configuration
│   ├── db.php              # Database layer
│   ├── security.php        # Headers, sessions, CSRF, escaping
│   ├── auth.php            # Login, registration, guards
│   ├── wireguard.php       # WireGuard peer management
│   ├── schema.sql          # Database schema
│   ├── schema-wireguard.sql
│   └── views/              # Page templates
├── html/                   # Web root (served by nginx)
│   ├── index.php           # Login page
│   ├── register.php        # Registration
│   ├── dashboard.php       # VPN config management
│   ├── profile.php         # User account info
│   ├── admin.php           # Admin panel
│   ├── logout.php
│   ├── api/wg-download.php # Config file download
│   ├── assets/css/app.css
│   ├── favicon.svg
│   └── manifest.json
└── deploy/
    ├── nginx-velnor.no.conf
    └── velnor-wg            # Privileged WireGuard helper
```

## Installation

### 1. Server Setup

```bash
# Install dependencies
sudo apt update
sudo apt install nginx php8.5-fpm php8.5-mysql php8.5-mbstring mysql-server wireguard wireguard-tools

# Install WireGuard and generate keys
cd /etc/wireguard
sudo wg genkey | sudo tee privatekey | wg pubkey | sudo tee publickey
```

### 2. WireGuard Configuration

```bash
sudo cp deploy/velnor-wg /usr/local/bin/
sudo chmod 755 /usr/local/bin/velnor-wg
```

Add to sudoers:
```bash
sudo visudo
# Add line: www-data ALL=(root) NOPASSWD: /usr/local/bin/velnor-wg
```

### 3. Database

```bash
sudo mysql < app/schema.sql
sudo mysql < app/schema-wireguard.sql
```

### 4. Configuration

Copy `app/config.php` and update:
- Database credentials
- WireGuard server public key
- App key: `openssl rand -hex 32`

### 5. Nginx

```bash
sudo cp deploy/nginx-velnor.no.conf /etc/nginx/sites-available/velnor.no
sudo ln -s /etc/nginx/sites-available/velnor.no /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

### 6. Permissions

```bash
sudo chown -R root:www-data /var/www/velnor.no
sudo find /var/www/velnor.no -type d -exec chmod 750 {} \;
sudo find /var/www/velnor.no -type f -exec chmod 640 {} \;
```

### 7. Enable IP Forwarding

```bash
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-velnor-wg.conf
sudo sysctl -p /etc/sysctl.d/99-velnor-wg.conf
```

### 8. Start WireGuard

```bash
sudo systemctl enable wg-quick@wg0
sudo systemctl start wg-quick@wg0
sudo wg show
```

## Usage

1. Visit `https://velnor.no/` and create an account (first account becomes admin)
2. Sign in to the dashboard
3. Generate a VPN configuration
4. Download the `.conf` file and import into WireGuard app
5. Connect and verify traffic routes through the VPN

## Security Features

- **Prepared Statements** — All SQL queries use PDO prepared statements; no string interpolation
- **CSRF Protection** — Per-session tokens on all state-changing operations
- **Password Hashing** — Argon2id (PHP 8.5) or bcrypt cost 12
- **Brute-Force Throttling** — 5 failed attempts locks an account for 15 minutes; 20 failures from one IP blocks that address
- **Session Fingerprinting** — User-agent hash tied to session; stolen cookies unusable elsewhere
- **Content Security Policy** — `default-src 'none'` with strict allowlist
- **HTTPS Only** — HTTP redirects to HTTPS; HSTS header set
- **No Private Key Storage** — Client private keys are generated once and never persisted

## Admin Panel

The admin dashboard at `/admin.php` allows:
- View all users and their login history
- Create new user accounts
- Reset user passwords
- Enable/disable accounts
- Revoke VPN configurations
- Monitor sign-in logs

## Database Schema

### users
- id, username, password_hash, role, is_active
- registered_ip, registered_at
- last_login_ip, last_login_at, prev_login_ip, prev_login_at
- failed_attempts, locked_until

### wireguard_peers
- id, user_id, public_key, assigned_ip
- created_at

### login_log
- id, user_id, username_attempted, ip, user_agent, event
- created_at

## Configuration

Edit `app/config.php`:

```php
'db' => [
    'host'    => '127.0.0.1',
    'name'    => 'velnor',
    'user'    => 'velnor_app',
    'pass'    => '...',  // Long random password
],

'security' => [
    'app_key'               => '...',  // openssl rand -hex 32
    'session_idle_timeout'  => 1800,   // 30 minutes
    'session_absolute_limit'=> 43200,  // 12 hours
    'password_min_length'   => 12,
    'max_failed_per_user'   => 5,
    'max_failed_per_ip'     => 20,
    'lockout_seconds'       => 900,    // 15 minutes
    'registration_open'     => false,  // Close signup once you have accounts
],
```

## No External Dependencies

This project uses:
- Native PHP (no frameworks)
- PDO for database access
- WireGuard CLI tools (system package)
- Nginx (web server)

No Composer, no npm, no dependency hell.

## Privacy Policy

We don't collect, log, or store:
- Your browsing history
- Your IP address (except to assign a VPN address)
- Your DNS queries
- Your traffic metadata

Your data belongs to you.

## License

Private project. Not for public distribution.

---

**Made with security and privacy in mind.** 🇳🇴
