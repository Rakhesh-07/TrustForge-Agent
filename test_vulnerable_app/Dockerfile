# VULNERABILITY: Using unpinned base image
FROM python:latest

WORKDIR /app

COPY . /app

RUN pip install -r requirements.txt

# VULNERABILITY: Exposing dangerous management port
EXPOSE 22
EXPOSE 5000

# VULNERABILITY: Hardcoded environment secret database URL
ENV DB_CONNECTION_STRING="postgresql://db_admin:supersecurepwd123@db:5432/production"

# VULNERABILITY: Missing USER directive (runs as root by default)
CMD ["python", "main.py"]
