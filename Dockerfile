# Imagen de producción del portal
FROM python:3.13-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY herramientas ./herramientas
ENV ENTORNO=produccion CARPETA_DATOS=/datos
RUN useradd -m portal && mkdir -p /datos && chown portal /datos
USER portal
EXPOSE 8000
CMD ["uvicorn", "app.principal:aplicacion", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
