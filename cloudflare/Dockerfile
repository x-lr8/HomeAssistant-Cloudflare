FROM python:3.12-slim
RUN pip install --no-cache-dir 'certbot>=3,<6' 'certbot-dns-cloudflare>=3,<6' requests
WORKDIR /app
COPY main.py /app/main.py
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/main.py"]
