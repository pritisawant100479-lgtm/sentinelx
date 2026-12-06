FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt psycopg2-binary
RUN useradd -m sentinel && mkdir -p /srv/data && chown sentinel /srv/data
COPY --chown=sentinel . .
USER sentinel
EXPOSE 8000 8501
CMD ["uvicorn", "app.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
