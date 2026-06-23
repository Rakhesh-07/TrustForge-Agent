# Pinned secure Python base image
FROM python:3.11-slim

# Prevent python from writing pyc files and buffering stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Create a non-root system user and group for safety
RUN groupadd -r trustforge && useradd -r -g trustforge -m -d /home/trustforge trustforge

# Copy configurations first to leverage Docker cache
COPY requirements.txt setup.py /app/

# Install python dependencies
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir -e .

# Copy application source
COPY trustforge/ /app/trustforge/

# Change ownership of /app to the non-root user
RUN chown -R trustforge:trustforge /app

# Switch to the non-root user
USER trustforge

# Default command runs the CLI help
ENTRYPOINT ["trustforge"]
CMD ["--help"]
