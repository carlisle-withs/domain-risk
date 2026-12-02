CREATE DATABASE IF NOT EXISTS `dns_app_proxy` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
CREATE USER IF NOT EXISTS 'dns_app_proxy'@'%' IDENTIFIED BY 'change-me-passive';
GRANT ALL PRIVILEGES ON `dns_app_proxy`.* TO 'dns_app_proxy'@'%';
FLUSH PRIVILEGES;
