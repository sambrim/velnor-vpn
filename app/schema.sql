-- velnor.no — schema
-- Run as root:  sudo mysql < schema.sql

CREATE DATABASE IF NOT EXISTS velnor
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE velnor;

CREATE TABLE IF NOT EXISTS users (
  id              INT UNSIGNED     NOT NULL AUTO_INCREMENT,
  username        VARCHAR(32)      NOT NULL,
  password_hash   VARCHAR(255)     NOT NULL,
  role            ENUM('user','admin') NOT NULL DEFAULT 'user',
  is_active       TINYINT(1)       NOT NULL DEFAULT 1,
  failed_attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  locked_until    DATETIME         NULL DEFAULT NULL,
  registered_ip   VARCHAR(45)      NOT NULL,
  registered_at   DATETIME         NOT NULL,
  last_login_at   DATETIME         NULL DEFAULT NULL,
  last_login_ip   VARCHAR(45)      NULL DEFAULT NULL,
  prev_login_at   DATETIME         NULL DEFAULT NULL,
  prev_login_ip   VARCHAR(45)      NULL DEFAULT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uniq_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS login_log (
  id                 BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id            INT UNSIGNED    NULL DEFAULT NULL,
  username_attempted VARCHAR(32)     NOT NULL,
  ip                 VARCHAR(45)     NOT NULL,
  user_agent         VARCHAR(255)    NOT NULL DEFAULT '',
  event              ENUM('register','login_success','login_failed','logout','password_reset','account_locked')
                     NOT NULL,
  created_at         DATETIME        NOT NULL,
  PRIMARY KEY (id),
  KEY idx_user    (user_id, created_at),
  KEY idx_ip      (ip, created_at),
  KEY idx_created (created_at),
  CONSTRAINT fk_log_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Application account. Change the password before running.
-- Deliberately has no DDL rights: no CREATE / DROP / ALTER.
CREATE USER IF NOT EXISTS 'velnor_app'@'localhost'
  IDENTIFIED BY 'LMA0DankMeme123Pepe420BlazeIT!!!';

GRANT SELECT, INSERT, UPDATE, DELETE ON velnor.* TO 'velnor_app'@'localhost';
FLUSH PRIVILEGES;
