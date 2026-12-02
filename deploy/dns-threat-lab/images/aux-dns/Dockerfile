FROM python:3.11-slim

RUN pip install --no-cache-dir dnslib==0.9.24

WORKDIR /app

COPY ./images/aux-dns/dns_server.py /app/dns_server.py

CMD ["python", "/app/dns_server.py"]

