-- velnor.no — WireGuard schema
-- Run as root:  sudo mysql < /var/www/velnor.no/app/schema-wireguard.sql

USE velnor;

CREATE TABLE IF NOT EXISTS wireguard_peers (
  id              INT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id         INT UNSIGNED NOT NULL,
  public_key      VARCHAR(44)  NOT NULL,
  private_key     VARCHAR(44)  NOT NULL,
  assigned_ip     VARCHAR(15)  NOT NULL,
  created_at      DATETIME     NOT NULL,
  last_accessed   DATETIME     NULL DEFAULT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uniq_user_peer (user_id),
  UNIQUE KEY uniq_public_key (public_key),
  UNIQUE KEY uniq_ip (assigned_ip),
  CONSTRAINT fk_peer_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
