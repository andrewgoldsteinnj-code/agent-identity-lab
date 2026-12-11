# One image for every lab service. Lab use only: no secrets, keys are made at runtime.
FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /lab

COPY requirements-lock.txt .
RUN pip install --no-cache-dir -r requirements-lock.txt

COPY issuer/ issuer/
COPY toolserver/ toolserver/
COPY agents/ agents/
COPY docs/ docs/
COPY attacks/ attacks/

RUN useradd --create-home --uid 10001 lab && mkdir /audit && chown lab /audit
USER lab
