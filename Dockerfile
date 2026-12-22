# MediMind container image (Secure DevOps, Weeks 5-6)
# Start from a small official Python image
FROM python:3.13-slim

# Work inside /app in the container
WORKDIR /app

# Install the libraries first (this layer is reused when only the code changes)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy ONLY the files the app needs, by name (never "COPY . .")
COPY app.py .
COPY templates/ templates/
COPY static/ static/

# Week 6: least privilege - a normal user, not root, runs the app
RUN useradd --no-create-home appuser && chown appuser /app
USER appuser

# Inside a container Flask must listen on 0.0.0.0 to be reachable from outside
ENV HOST=0.0.0.0
EXPOSE 5000

CMD ["python", "app.py"]
