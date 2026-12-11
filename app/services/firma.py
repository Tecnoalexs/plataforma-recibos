"""Firma electrónica de recibos a través de un Proveedor de Servicios de Certificación (PSC).

`ProveedorFirma` es la interfaz. El resto del sistema solo depende de ella, de modo
que cambiar del PSC simulado al PSC real (PROCERT u otro acreditado ante SUSCERTE)
es cambiar una clase, no el portal.

IMPORTANTE: `PSCSimulado` genera su propia autoridad de certificación de prueba.
Sus firmas NO tienen validez legal; sirven para desarrollar y probar el flujo.
En producción la firma PAdES embebida en el PDF la hace el servicio de firma
(Java + EU DSS) con el certificado del PSC acreditado y su sello de tiempo.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .. import config


@dataclass
class ResultadoFirma:
    proveedor: str
    algoritmo: str
    firma_b64: str
    certificado_pem: str
    firmante_nombre: str
    sello_tiempo: dict          # {"fecha": iso, "hash": hex, "firma_tsa_b64": ..., "tsa": nombre}


class ProveedorFirma(Protocol):
    nombre: str

    def firmar(self, documento: bytes, empresa: dict, firmante: str) -> ResultadoFirma: ...

    def verificar(self, documento: bytes, firma: dict) -> tuple[bool, str]: ...


def _ahora() -> datetime:
    return datetime.now(timezone.utc)


class PSCSimulado:
    """AC de pruebas local con certificados ECDSA P-256 por empresa y TSA simulada."""

    nombre = "PSC SIMULADO (solo pruebas, sin validez legal)"

    def __init__(self, directorio: Path | None = None):
        self.dir = Path(directorio or config.DATA_DIR / "psc_simulado")
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca_key, self.ca_cert = self._cargar_o_crear_ca()
        self.tsa_key = self._cargar_o_crear_llave("tsa.key")

    # ---------- llaves y certificados
    def _cargar_o_crear_llave(self, nombre: str) -> ec.EllipticCurvePrivateKey:
        ruta = self.dir / nombre
        if ruta.exists():
            return serialization.load_pem_private_key(ruta.read_bytes(), password=None)
        key = ec.generate_private_key(ec.SECP256R1())
        ruta.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        ruta.chmod(0o600)
        return key

    def _cargar_o_crear_ca(self):
        key = self._cargar_o_crear_llave("ca.key")
        ruta = self.dir / "ca.pem"
        if ruta.exists():
            return key, x509.load_pem_x509_certificate(ruta.read_bytes())
        nombre = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PSC SIMULADO - SOLO PRUEBAS"),
            x509.NameAttribute(NameOID.COMMON_NAME, "AC PSC SIMULADO (SIN VALIDEZ LEGAL)"),
        ])
        cert = (
            x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_ahora() - timedelta(days=1)).not_valid_after(_ahora() + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        ruta.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return key, cert

    def _certificado_empresa(self, empresa: dict, firmante: str):
        sufijo = hashlib.sha256(firmante.encode()).hexdigest()[:8]
        base = self.dir / f"empresa_{empresa['id']}_{sufijo}"
        key = self._cargar_o_crear_llave(base.name + ".key")
        ruta = base.with_suffix(".pem")
        if ruta.exists():
            cert = x509.load_pem_x509_certificate(ruta.read_bytes())
            if cert.not_valid_after_utc > _ahora():
                return key, cert
        sujeto = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "VE"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, empresa["razon_social"][:64]),
            x509.NameAttribute(NameOID.SERIAL_NUMBER, empresa["rif"]),
            x509.NameAttribute(NameOID.COMMON_NAME, firmante[:64]),
        ])
        cert = (
            x509.CertificateBuilder().subject_name(sujeto).issuer_name(self.ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(_ahora() - timedelta(minutes=5)).not_valid_after(_ahora() + timedelta(days=365))
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(self.ca_key, hashes.SHA256())
        )
        ruta.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return key, cert

    # ---------- operaciones
    def _sello_tiempo(self, digest_hex: str) -> dict:
        fecha = _ahora().isoformat(timespec="seconds")
        contenido = json.dumps({"hash": digest_hex, "fecha": fecha}, sort_keys=True).encode()
        firma = self.tsa_key.sign(contenido, ec.ECDSA(hashes.SHA256()))
        return {"tsa": "TSA SIMULADA", "hash": digest_hex, "fecha": fecha,
                "firma_tsa_b64": base64.b64encode(firma).decode()}

    def firmar(self, documento: bytes, empresa: dict, firmante: str) -> ResultadoFirma:
        key, cert = self._certificado_empresa(empresa, firmante)
        firma = key.sign(documento, ec.ECDSA(hashes.SHA256()))
        digest = hashlib.sha256(documento).hexdigest()
        return ResultadoFirma(
            proveedor=self.nombre, algoritmo="ECDSA-P256-SHA256",
            firma_b64=base64.b64encode(firma).decode(),
            certificado_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
            firmante_nombre=firmante, sello_tiempo=self._sello_tiempo(digest),
        )

    def verificar(self, documento: bytes, firma: dict) -> tuple[bool, str]:
        try:
            cert = x509.load_pem_x509_certificate(firma["certificado_pem"].encode())
            cert.verify_directly_issued_by(self.ca_cert)
        except (ValueError, TypeError, InvalidSignature):
            return False, "El certificado no fue emitido por la autoridad de certificación esperada"
        try:
            cert.public_key().verify(base64.b64decode(firma["firma_b64"]), documento, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False, "La firma no corresponde al documento: fue modificado"
        sello = json.loads(firma["sello_tiempo"]) if isinstance(firma["sello_tiempo"], str) else firma["sello_tiempo"]
        digest = hashlib.sha256(documento).hexdigest()
        if sello.get("hash") != digest:
            return False, "El sello de tiempo no corresponde al documento"
        contenido = json.dumps({"hash": sello["hash"], "fecha": sello["fecha"]}, sort_keys=True).encode()
        try:
            self.tsa_key.public_key().verify(base64.b64decode(sello["firma_tsa_b64"]), contenido,
                                             ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False, "El sello de tiempo no es válido"
        return True, "Firma y sello de tiempo válidos"

    def certificado_info(self, empresa: dict, firmante: str) -> dict:
        _, cert = self._certificado_empresa(empresa, firmante)
        return {
            "titular": cert.subject.rfc4514_string(),
            "emisor": cert.issuer.rfc4514_string(),
            "serial": format(cert.serial_number, "x"),
            "vence": cert.not_valid_after_utc.date().isoformat(),
        }


class PSCAcreditado:
    """Conector para el PSC real (por ejemplo PROCERT). Pendiente del contrato y la API.

    Lo que debe implementar, según lo que se pida en la cotización:
      1. Autenticación con la API de firma remota del PSC (credenciales por empresa).
      2. Envío del hash del PDF (o del PDF) y recepción de la firma PAdES-B-LT.
      3. Sello de tiempo del servicio TSA del PSC.
      4. Verificación con la cadena de la AC Raíz de SUSCERTE.
    """

    nombre = "PSC acreditado ante SUSCERTE"

    def firmar(self, documento: bytes, empresa: dict, firmante: str) -> ResultadoFirma:
        raise NotImplementedError("Conector del PSC pendiente: requiere contrato y credenciales de la API")

    def verificar(self, documento: bytes, firma: dict) -> tuple[bool, str]:
        raise NotImplementedError


_proveedor: ProveedorFirma | None = None


def proveedor() -> ProveedorFirma:
    global _proveedor
    if _proveedor is None:
        _proveedor = PSCSimulado() if config.PROVEEDOR_FIRMA == "simulado" else PSCAcreditado()
    return _proveedor


def reiniciar_proveedor() -> None:
    global _proveedor
    _proveedor = None
