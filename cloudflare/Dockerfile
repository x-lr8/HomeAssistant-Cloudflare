FROM python:3.12-slim
RUN pip install --no-cache-dir 'certbot>=5,<6' 'certbot-dns-cloudflare>=5,<6' requests
WORKDIR /app
COPY main.py dashboard.py dashboard.js ha_publish.py config.yaml /app/
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/main.py"]
