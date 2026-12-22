FROM python:3.12-slim

WORKDIR /code
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY soc_analyzer ./soc_analyzer

EXPOSE 8000
CMD ["uvicorn", "soc_analyzer.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
