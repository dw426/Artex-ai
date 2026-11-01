FROM php:8.2-apache
# ping 명령(명령어 주입 데모용) 설치
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY index.php upload.php tools.php /var/www/html/
RUN mkdir -p /var/www/html/uploads && chown -R www-data:www-data /var/www/html/uploads
EXPOSE 80
