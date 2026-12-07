"""Cierre automatico VERIFICADO de SC1 (solo la puerta HTTP aislada del laboratorio).

Este modulo NO afirma que Wazuh haya detectado o bloqueado un ataque,
NO cambia la defensa productiva, ni bloquea la IP en el firewall del sistema.
Solo registra una respuesta comprobada por el receptor Ethernet de laboratorio.
Requiere CYBERSHIELD_LAB_AUTOCLOSE=1 y autenticacion admin/engineer.
"""
from datetime import datetime, timedelta, timezone
import json
import os

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from app.core.auth_dependencies import require_roles
from app.database.connection import get_db
from app.models.event import Event
from app.models.incident import Incident
from app.models.response_action import ResponseAction

router = APIRouter(prefix="/lab", tags=["Laboratory"])
ACTION_TYPE = "LAB_HTTP_RATE_LIMIT"


class SC1VerifiedCompletion(BaseModel):
    incident_id: int = Field(gt=0)
    received_requests: int = Field(ge=12, le=12)
    denied_probe_status: int = Field(ge=429, le=429)
    observed_peer: str = Field(pattern=r"^192\.168\.77\.2$")
    receiver_ip: str = Field(pattern=r"^192\.168\.77\.1$")
    receiver_port: int = Field(ge=8787, le=8787)
    proof: str = Field(pattern=r"^SC1_RECEIVER_DENIED_THIRTEENTH_REQUEST$")


@router.post(
    "/scenarios/sc1/verified-completion",
    dependencies=[Depends(require_roles("admin", "engineer"))],
)
def complete_sc1_verified(
    data: SC1VerifiedCompletion,
    db: Session = Depends(get_db),
):
    if os.getenv("CYBERSHIELD_LAB_AUTOCLOSE", "0") != "1":
        raise HTTPException(403, "Autocierre de laboratorio deshabilitado")

    incident = (
        db.query(Incident)
        .filter(Incident.id == data.incident_id)
        .with_for_update()
        .first()
    )
    if incident is None:
        raise HTTPException(404, "Incidente no encontrado")

    event = db.query(Event).filter(Event.id == incident.event_id).first()
    details = dict((event.details or {}) if event is not None else {})
    if (
        event is None
        or event.source != "lab"
        or event.event_type != "multiple_login_attempts"
        or details.get("simulation") is not True
        or details.get("lab_scenario") != "sc1"
    ):
        raise HTTPException(409, "Solo se admiten incidentes SC1 simulados")

    created = event.created_at
    if created is None:
        raise HTTPException(409, "El evento no tiene fecha de creacion")
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    age = datetime.now(timezone.utc) - created
    if age < timedelta(seconds=-60) or age > timedelta(minutes=15):
        raise HTTPException(409, "El incidente SC1 ya no esta en la ventana de prueba")

    existing = (
        db.query(ResponseAction)
        .filter(ResponseAction.incident_id == incident.id)
        .order_by(ResponseAction.id.desc())
        .first()
    )
    if existing is not None:
        if existing.action_type == ACTION_TYPE and existing.status == "executed" and incident.status == "resolved":
            return {
                "ok": True, "incident_id": incident.id, "incident_status": "resolved",
                "action_type": existing.action_type, "action_status": existing.status,
                "action_id": existing.id, "already_completed": True,
            }
        raise HTTPException(409, "El incidente tiene una respuesta defensiva diferente o sin verificar")

    if incident.status not in ("open", "investigating"):
        raise HTTPException(409, "El incidente no admite autocierre")

    now = datetime.now(timezone.utc)
    action = ResponseAction(
        incident_id=incident.id,
        action_type=ACTION_TYPE,
        target="192.168.77.1:8787/activity",
        status="executed",
        reversible=True,
        duration_seconds=15,
        reason=(
            "CONTROL DE LABORATORIO: el receptor Ethernet limita los intentos "
            "ficticios de SC1 en su ruta /activity. No es un bloqueo de IP de "
            "Windows, Wazuh ni una contencion de un ataque SSH real."
        ),
        result=(
            "[LAB-SIMULATED] Origen Ethernet observado por receptor: 192.168.77.2; "
            "destino: 192.168.77.1:8787.\n"
            "[LAB-RECEIVED] 12 intentos de autenticacion ficticios recibidos.\n"
            "[LAB-BLOCKED] El receptor rechazo la decimotercera solicitud /activity con HTTP 429.\n"
            "[LAB-VERIFIED] Prueba SC1 completada y control HTTP del receptor verificado.\n"
            "[SCOPE] Solo aplica al puerto 8787 y a /activity; sin evidencia de respuesta Wazuh."
        ),
        executed_at=now,
    )
    db.add(action)

    # La IP previa de lab.py es un dato ficticio. Se conserva trazabilidad.
    details["lab_synthetic_source_ip"] = str(event.source_ip) if event.source_ip else None
    details["lab_observed_peer"] = data.observed_peer
    details["lab_receiver_ip"] = data.receiver_ip
    details["lab_receiver_port"] = data.receiver_port
    details["lab_verification"] = data.proof
    details["lab_verification_http_status"] = data.denied_probe_status
    details["lab_autoclosed"] = True
    event.details = details
    event.source_ip = data.observed_peer

    # Cierre del flujo SC1 con evidencia. En PostgreSQL existen restricciones:
    #   cs_state_pair: threat_status y workflow_status se definen en pareja
    #   cs_close_evidence: closed requiere resolved_at, reason y JSONB no vacio.
    # Nunca desactivar esas restricciones ni alterar incidentes no SC1.
    evidence = {
        "mode": "simulated_lab",
        "scope": "http_receiver_only",
        "action_type": ACTION_TYPE,
        "proof_source": "authenticated_local_ethernet_receiver",
        "proof": data.proof,
        "scenario": "sc1",
        "event_id": event.id,
        "incident_id": incident.id,
        "receiver_ip": data.receiver_ip,
        "receiver_port": data.receiver_port,
        "observed_peer": data.observed_peer,
        "received_requests": data.received_requests,
        "denied_probe_number": 13,
        "denied_probe_http_status": data.denied_probe_status,
        "verified_at": now.isoformat(),
        "duration_seconds": 15,
        "not_wazuh_or_firewall_block": True,
    }
    closure_reason = (
        "SC1 SIMULADO: limitador del receptor Ethernet /activity validado "
        "con 12 solicitudes ficticias y rechazo de la numero 13 (HTTP 429). "
        "Cierre administrativo automatico exclusivo del laboratorio; "
        "no constituye bloqueo de IP por Wazuh ni por el firewall."
    )

    columns = {
        col["name"]
        for col in inspect(db.get_bind()).get_columns("incidents", schema="public")
    }
    required = {
        "workflow_status", "threat_status", "resolved_at",
        "resolution_reason", "resolution_evidence",
    }
    if "workflow_status" in columns:
        if not required.issubset(columns):
            raise HTTPException(409, "El esquema de cierre esta incompleto")

        # Un solo UPDATE satisface las restricciones CHECK de PostgreSQL.
        # No se modifican assigned_to ni assigned_at (cs_owner_pair).
        db.execute(
            text("""
                UPDATE public.incidents
                   SET status = 'resolved',
                       threat_status = 'contained',
                       workflow_status = 'closed',
                       resolved_at = :closed_at,
                       resolution_reason = :reason,
                       resolution_evidence = CAST(:evidence AS jsonb)
                 WHERE id = :iid
            """),
            {
                "iid": incident.id,
                "closed_at": now,
                "reason": closure_reason,
                "evidence": json.dumps(evidence, ensure_ascii=False),
            },
        )
    else:
        # Compatibilidad con bases antiguas sin flujo de cierre.
        incident.status = "resolved"
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(action)
    db.refresh(incident)
    return {
        "ok": True,
        "incident_id": incident.id,
        "incident_status": incident.status,
        "action_id": action.id,
        "action_type": action.action_type,
        "action_status": action.status,
        "verification": "lab_http_rate_limit_only",
        "already_completed": False,
    }


# ==============================================================
# SC2: Device Trust verificado con identificador ficticio nuevo.
# Solo laboratorio Ethernet local, NO deshabilita Device Trust.
# ==============================================================
from app.models.access_event import AccessEvent
from app.models.user import User
from app.services.device_trust_service import (
    evaluate_device_trust as _sc2_evaluate_device_trust,
    create_access_event as _sc2_create_access_event,
)
from app.schemas.event import SecurityEventRequest as _SC2SecurityEventRequest
from app.services.event_service import process_security_event as _sc2_process_security_event

_SC2_ACTION = "RESTRICT_DEVICE_ACCESS"
_SC2_PROOF = "SC2_DEVICE_TRUST_UNREGISTERED_DENIED"


class SC2VerifiedCompletion(BaseModel):
    device_uuid: str = Field(pattern=r"^PRUEBA-SC2-[a-f0-9]{16}$", max_length=27)
    observed_peer: str = Field(pattern=r"^192\.168\.77\.2$")
    receiver_ip: str = Field(pattern=r"^192\.168\.77\.1$")
    receiver_port: int = Field(ge=8787, le=8787)
    proof: str = Field(pattern=r"^SC2_DEVICE_TRUST_UNREGISTERED_DENIED$")


@router.post("/scenarios/sc2/verified-completion")
def complete_sc2_verified(
    data: SC2VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin", "engineer")),
):
    """Cierra SC2 SOLO si la BD verifica que Device Trust denegó el UUID de prueba.

    Al recibir la prueba real por Ethernet, el receptor local autenticado llama
    este endpoint con un identificador efímero PRUEBA-SC2-. La denegación es
    una comprobación REAL del servicio Device Trust, NO significa que el sistema
    operativo Windows o el dispositivo físico Gisela hayan sido bloqueados.
    """
    if os.getenv("CYBERSHIELD_LAB_AUTOCLOSE", "0") != "1":
        raise HTTPException(403, "Autocierre de laboratorio deshabilitado")

    # Una repetición de /finish no crea eventos ni incidentes duplicados.
    previous = (
        db.query(Event)
        .filter(
            Event.event_type == "unauthorized_device_access",
            Event.source == "device_trust",
            Event.details["lab_scenario"].astext == "sc2",
            Event.details["device_uuid"].astext == data.device_uuid,
        )
        .order_by(Event.id.desc())
        .first()
    )

    if previous is not None:
        event = previous
        details = dict(event.details or {})
        if (
            details.get("lab_operator_user_id") != current_user.id
            or str(event.source_ip) != data.observed_peer
            or details.get("lab_receiver_ip") != data.receiver_ip
        ):
            raise HTTPException(409, "La prueba SC2 previa no corresponde a este operador/receptor")
        incident = (
            db.query(Incident)
            .filter(Incident.event_id == event.id)
            .with_for_update()
            .first()
        )
        if incident is None:
            raise HTTPException(409, "SC2 anterior sin incidente; revisar antes de reintentar")
        processed = None
        access_id = details.get("access_event_id")
    else:
        # El ID PRUEBA-SC2- se genera en el receptor autenticado, nunca es
        # UUID de hardware real, ni se registra como dispositivo confiable.
        first_decision = _sc2_evaluate_device_trust(
            db, user_id=current_user.id,
            device_uuid=data.device_uuid, source_ip=data.observed_peer,
        )
        if (
            first_decision.get("allowed") is not False
            or first_decision.get("decision") != "restricted"
            or first_decision.get("reason") != "device_not_registered"
            or first_decision.get("device_id") is not None
        ):
            raise HTTPException(409, "Device Trust NO rechazó un dispositivo no registrado; no se crea autocierre")

        access = _sc2_create_access_event(
            db, user_id=current_user.id, device_id=None, session_id=None,
            event_type="unauthorized_device_access",
            decision="restricted", severity="HIGH",
            source_ip=data.observed_peer,
            details={
                "device_uuid": data.device_uuid,
                "reason": "device_not_registered", "allowed": False,
                "simulation": True, "lab_scenario": "sc2",
                "receiver_ip": data.receiver_ip,
            },
        )
        access_id = access.id
        processed = _sc2_process_security_event(
            db,
            _SC2SecurityEventRequest(
                event_type="unauthorized_device_access",
                source="device_trust",
                source_ip=data.observed_peer,
                server_id=2,
                description=(
                    "SC2 laboratorio: Device Trust rechazó un UUID ficticio "
                    "no registrado, enviado desde la laptop de pruebas Ethernet"
                ),
                scope="BLOCKED",
                details={
                    "auth_result": "success",
                    "auth_context": "operador_laboratorio_autenticado; no inicio de sesion del dispositivo",
                    "device_state": "unregistered",
                    "device_uuid": data.device_uuid,
                    "allowed": False,
                    "device_trust_real": True,
                    "access_event_id": access_id,
                    "simulation": True,
                    "lab_scenario": "sc2",
                    "lab_operator_user_id": current_user.id,
                    "lab_receiver_ip": data.receiver_ip,
                    "lab_receiver_port": data.receiver_port,
                    "lab_observed_peer": data.observed_peer,
                },
            ),
        )
        incident_id = (processed.get("incident") or {}).get("id")
        if incident_id is None:
            raise HTTPException(409, "Device Trust no generó un incidente SC2")
        # process_security_event realiza COMMIT, por lo que podemos consultar
        # las filas definitivas antes del cierre en otra transacción.
        incident = (
            db.query(Incident)
            .filter(Incident.id == incident_id)
            .with_for_update()
            .first()
        )
        event = db.query(Event).filter(Event.id == incident.event_id).first()
        if event is None:
            raise HTTPException(409, "No se encontró evento SC2 tras la creación")

    created = event.created_at
    if created is None:
        raise HTTPException(409, "SC2 sin fecha de evento")
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    delta = datetime.now(timezone.utc) - created
    if delta > timedelta(minutes=15) or delta < timedelta(seconds=-60):
        raise HTTPException(409, "La verificación SC2 excedió la ventana de laboratorio")

    access = db.query(AccessEvent).filter(AccessEvent.id == access_id).first()
    access_details = dict(access.details or {}) if access else {}
    if not (
        access is not None
        and access.user_id == current_user.id
        and access.device_id is None
        and access.session_id is None
        and access.event_type == "unauthorized_device_access"
        and access.decision == "restricted"
        and str(access.source_ip) == data.observed_peer
        and access_details.get("device_uuid") == data.device_uuid
        and access_details.get("allowed") is False
        and access_details.get("lab_scenario") == "sc2"
    ):
        raise HTTPException(409, "No hay evidencia AccessEvent válida de denegación SC2")

    # Segunda evaluación contra el registro de dispositivos del backend.
    second_decision = _sc2_evaluate_device_trust(
        db, user_id=current_user.id,
        device_uuid=data.device_uuid, source_ip=data.observed_peer,
    )
    if not (
        second_decision.get("allowed") is False
        and second_decision.get("decision") == "restricted"
        and second_decision.get("reason") == "device_not_registered"
        and second_decision.get("device_id") is None
    ):
        raise HTTPException(409, "La denegación ya no se verifica; incidente permanece abierto")

    action = (
        db.query(ResponseAction)
        .filter(ResponseAction.incident_id == incident.id)
        .order_by(ResponseAction.id.desc())
        .with_for_update()
        .first()
    )
    if (
        action is None
        or action.action_type != _SC2_ACTION
        or action.target != data.device_uuid
        or action.status not in ("pending", "approved", "executed")
    ):
        raise HTTPException(409, "SC2 sin acción RESTRICT_DEVICE_ACCESS válida; revisar bridge")

    if incident.status == "resolved":
        workflow = db.execute(text("""
            SELECT workflow_status FROM public.incidents WHERE id = :id
        """), {"id": incident.id}).scalar_one_or_none()
        if action.status == "executed" and workflow == "closed":
            return {
                "ok": True,
                "incident_id": incident.id,
                "event_id": event.id,
                "event_type": event.event_type,
                "risk_level": incident.severity,
                "detected": True,
                "incident_status": "resolved",
                "action_id": action.id,
                "action_type": action.action_type,
                "action_status": "executed",
                "verification": "device_trust_db_restricted_lab_uuid",
                "device_uuid": data.device_uuid,
                "access_event_id": access.id,
                "already_completed": True,
            }
        raise HTTPException(409, "Estado SC2 resuelto sin evidencia de cierre consistente")
    if incident.status not in ("open", "investigating"):
        raise HTTPException(409, "SC2 no admite autocierre en su estado actual")

    now = datetime.now(timezone.utc)
    action.status = "executed"
    action.executed_at = action.executed_at or now
    action.reason = (
        "SC2 laboratorio: CyberShield Device Trust denegó un UUID de prueba "
        "no registrado en PostgreSQL, asociado al operador autenticado. "
        "No constituye bloqueo físico de Gisela ni cambio de firewall."
    )
    action.result = (
        f"[LAB-ETHERNET] Origen del receptor: {data.observed_peer} -> "
        f"{data.receiver_ip}:{data.receiver_port}.\n"
        f"[DEVICE-TRUST] Dispositivo ficticio no registrado: {data.device_uuid}.\n"
        "[DECISION] allowed=false, decision=restricted, reason=device_not_registered.\n"
        f"[DB-ACCESS-EVENT] Registro de denegación #{access.id} confirmado.\n"
        "[LAB-VERIFIED] Segunda evaluación Device Trust: acceso rechazado.\n"
        "[SCOPE] Rechazo lógico de este UUID de prueba; ningún host físico o usuario bloqueado."
    )

    evidence = {
        "mode": "device_trust_lab",
        "scenario": "sc2",
        "action_type": _SC2_ACTION,
        "proof": _SC2_PROOF,
        "scope": "unregistered_ephemeral_device_uuid",
        "event_id": event.id,
        "incident_id": incident.id,
        "access_event_id": access.id,
        "device_uuid": data.device_uuid,
        "observed_peer": data.observed_peer,
        "receiver_ip": data.receiver_ip,
        "receiver_port": data.receiver_port,
        "decision": "restricted",
        "allowed": False,
        "verification_decision": second_decision,
        "verified_at": now.isoformat(),
        "does_not_block_physical_host": True,
    }
    columns = {
        c["name"] for c in inspect(db.get_bind()).get_columns("incidents", schema="public")
    }
    required = {
        "workflow_status", "threat_status", "resolved_at",
        "resolution_reason", "resolution_evidence",
    }
    if not required.issubset(columns):
        raise HTTPException(409, "El esquema obligatorio de cierre de incidentes no está disponible")

    event_details = dict(event.details or {})
    event_details["lab_autoclosed"] = True
    event_details["lab_verification"] = _SC2_PROOF
    event_details["lab_verification_at"] = now.isoformat()
    event.details = event_details

    # Cumplimos TODAS las restricciones de PostgreSQL en un único UPDATE.
    db.execute(
        text("""
            UPDATE public.incidents
               SET status = 'resolved',
                   threat_status = 'contained',
                   workflow_status = 'closed',
                   resolved_at = :closed_at,
                   resolution_reason = :reason,
                   resolution_evidence = CAST(:evidence AS jsonb)
             WHERE id = :iid
        """),
        {
            "iid": incident.id,
            "closed_at": now,
            "reason": (
                "SC2 LAB: CyberShield Device Trust verificó un rechazo lógico "
                "por UUID ficticio no registrado; AccessEvent y reevaluación "
                "corroborados. No se bloqueó una laptop física."
            ),
            "evidence": json.dumps(evidence, ensure_ascii=False),
        },
    )
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(incident)
    db.refresh(action)
    return {
        "ok": True,
        "incident_id": incident.id,
        "event_id": event.id,
        "event_type": event.event_type,
        "risk_level": incident.severity,
        "detected": True,
        "incident_status": incident.status,
        "action_id": action.id,
        "action_type": action.action_type,
        "action_status": action.status,
        "verification": "device_trust_db_restricted_lab_uuid",
        "device_uuid": data.device_uuid,
        "access_event_id": access.id,
        "already_completed": False,
    }
# Fin SC2.

# ==============================================================
# SC3 - Archivo señuelo de WSL; modificación y protección reales
# del archivo DEMO. No afirma detección Wazuh FIM ni protección
# de ficheros reales del host. No acepta rutas del cliente.
# ==============================================================
import hashlib as _sc3_hashlib
import stat as _sc3_stat
from pathlib import Path as _SC3Path

from app.schemas.event import SecurityEventRequest as _SC3SecurityEventRequest
from app.services.event_service import process_security_event as _sc3_process_security_event

_SC3_PROOF = 'SC3_RECEIVER_DEMO_FILE_MODIFIED'
_SC3_ACTION = 'PROTECT_CRITICAL_FILE'


class SC3VerifiedCompletion(BaseModel):
    run_id: str = Field(pattern=r'^PRUEBA-SC3-[a-f0-9]{16}$', max_length=27)
    observed_peer: str = Field(pattern=r'^192\.168\.77\.2$')
    receiver_ip: str = Field(pattern=r'^192\.168\.77\.1$')
    receiver_port: int = Field(ge=8787, le=8787)
    receiver_file_before_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    receiver_file_after_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    proof: str = Field(pattern=r'^SC3_RECEIVER_DEMO_FILE_MODIFIED$')


def _sc3_prepare_sandbox(run_id):
    """Crear/mutar SOLO un archivo nuevo bajo una carpeta privada del servidor.

    Rechaza enlaces simbólicos. No recibe rutas de red o de la petición HTTP.
    El archivo se conserva como evidencia para la demostración; chmod 0444
    limita escritura de usuarios ordinarios, no del root de Linux.
    """
    base = _SC3Path.home() / '.local' / 'share' / 'cybershield-lab' / 'sc3'
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = base.lstat()
    if not _sc3_stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise HTTPException(409, 'Carpeta SC3 no es un directorio privado del servicio')
    if base.is_symlink():
        raise HTTPException(409, 'Ruta SC3 no puede ser un enlace simbólico')

    path = base / (run_id + '.txt')
    before = ('CyberShield SC3: archivo SEÑUELO aislado\n' +
              f'Ejecución {run_id}\n' +
              'Esta informacion es ficticia.\n').encode('utf-8')
    after = before + b'CAMBIO_CONTROLADO_DE_PRUEBA_SC3\n'
    before_sha = _sc3_hashlib.sha256(before).hexdigest()
    after_sha = _sc3_hashlib.sha256(after).hexdigest()

    if not path.exists() and not path.is_symlink():
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(path), flags, 0o600)
        except FileExistsError:
            raise HTTPException(409, 'SC3: archivo de prueba ya existe de forma inesperada')
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(before)
                f.flush()
                os.fsync(f.fileno())
            with path.open('ab') as f:
                f.write(b'CAMBIO_CONTROLADO_DE_PRUEBA_SC3\n')
                f.flush()
                os.fsync(f.fileno())
            # Defensa limitada: retirar bits de escritura del señuelo.
            path.chmod(0o444)
        except Exception:
            # No eliminar evidencia parcial: debe investigarse antes de reintentar.
            raise

    s = path.lstat()
    if not _sc3_stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or path.is_symlink():
        raise HTTPException(409, 'SC3: no se verificó archivo regular propietario del servicio')
    if _sc3_stat.S_IMODE(s.st_mode) != 0o444:
        raise HTTPException(409, 'SC3: archivo señuelo NO tiene permisos 0444; no se autocierra')
    if path.read_bytes() != after:
        raise HTTPException(409, 'SC3: el contenido difiere del cambio esperado; no se autocierra')
    if _sc3_hashlib.sha256(path.read_bytes()).hexdigest() != after_sha:
        raise HTTPException(409, 'SC3: SHA256 inesperado; no se autocierra')
    return str(path), before_sha, after_sha


@router.post('/scenarios/sc3/verified-completion')
def complete_sc3_verified(
    data: SC3VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles('admin', 'engineer')),
):
    """Demo Ethernet -> archivo señuelo WSL -> chmod 0444 -> evidencia -> cierre.

    La máquina Gisela solo inicia un evento de laboratorio. El backend
    manipula exclusivamente su propio archivo ficticio en un directorio
    privado. Wazuh FIM no es el origen de esta detección.
    """
    if os.getenv('CYBERSHIELD_LAB_AUTOCLOSE', '0') != '1':
        raise HTTPException(403, 'Autocierre de laboratorio deshabilitado')
    if data.receiver_file_before_sha256 == data.receiver_file_after_sha256:
        raise HTTPException(409, 'El receptor no observó cambio en el señuelo de Windows')

    # Idempotencia: una misma ejecución nunca debe producir dos incidentes.
    previous = (db.query(Event)
        .filter(Event.event_type == 'suspicious_file_change',
                Event.source == 'lab',
                Event.details['lab_scenario'].astext == 'sc3',
                Event.details['lab_run_id'].astext == data.run_id)
        .order_by(Event.id.desc()).first())
    if previous is not None:
        details = dict(previous.details or {})
        if (details.get('lab_operator_user_id') != current_user.id or
            str(previous.source_ip) != data.observed_peer or
            details.get('lab_receiver_ip') != data.receiver_ip or
            details.get('receiver_file_before_sha256') != data.receiver_file_before_sha256 or
            details.get('receiver_file_after_sha256') != data.receiver_file_after_sha256):
            raise HTTPException(409, 'La ejecución SC3 pertenece a otra prueba u operador')

    # Evidencia sobre un archivo nuevo propio del backend; no se aceptan
    # rutas desde Gisela. Si la comprobación falla, permanece abierto.
    try:
        lab_path, initial_sha, changed_sha = _sc3_prepare_sandbox(data.run_id)
    except OSError as exc:
        raise HTTPException(409, 'SC3: no se pudo proteger archivo del laboratorio: ' + str(exc)) from exc

    if previous is None:
        result = _sc3_process_security_event(db, _SC3SecurityEventRequest(
            event_type='suspicious_file_change',
            source='lab',
            source_ip=data.observed_peer,
            server_id=2,
            description=(
                'SC3 LAB: modificación benigna de un archivo señuelo en WSL; '
                'permisos de escritura retirados y verificados por CyberShield'
            ),
            scope='IMPACT',
            details={
                'authorized': False,
                'file_criticality': 'critical',
                'change_applied': True,
                'simulation': True,
                'lab_scenario': 'sc3',
                'lab_run_id': data.run_id,
                'integration': 'lab_verified_filesystem',
                'lab_operator_user_id': current_user.id,
                'lab_receiver_ip': data.receiver_ip,
                'lab_receiver_port': data.receiver_port,
                'lab_observed_peer': data.observed_peer,
                'receiver_file_before_sha256': data.receiver_file_before_sha256,
                'receiver_file_after_sha256': data.receiver_file_after_sha256,
                'lab_file': lab_path,
                'path': lab_path,
                'lab_original_sha256': initial_sha,
                'lab_modified_sha256': changed_sha,
            },
        ))
        id_ = (result.get('incident') or {}).get('id')
        if not isinstance(id_, int):
            raise HTTPException(409, 'SC3: no se creó incidente; revisar regla')
        incident = db.query(Incident).filter(Incident.id == id_).with_for_update().first()
        event = db.query(Event).filter(Event.id == incident.event_id).first()
    else:
        event = previous
        incident = (db.query(Incident)
                    .filter(Incident.event_id == event.id)
                    .with_for_update().first())
        if incident is None:
            raise HTTPException(409, 'SC3 existente sin incidente: revisar')

    created_at = event.created_at
    if created_at is None:
        raise HTTPException(409, 'SC3 sin fecha de detección')
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    age = datetime.now(timezone.utc) - created_at
    if age < timedelta(seconds=-60) or age > timedelta(minutes=15):
        raise HTTPException(409, 'SC3 fuera de la ventana de verificación de 15 minutos')

    # Verificar que se almacenará evidencia coherente con el archivo.
    details = dict(event.details or {})
    if (details.get('lab_scenario') != 'sc3' or
        details.get('simulation') is not True or
        details.get('lab_file') != lab_path or
        details.get('lab_modified_sha256') != changed_sha):
        raise HTTPException(409, 'SC3: evidencia del evento inconsistente')

    action = (db.query(ResponseAction)
        .filter(ResponseAction.incident_id == incident.id)
        .order_by(ResponseAction.id.desc()).with_for_update().first())
    if incident.status == 'resolved':
        workflow = db.execute(text('SELECT workflow_status FROM public.incidents WHERE id = :id'),
                              {'id': incident.id}).scalar_one_or_none()
        if (workflow == 'closed' and action is not None and
            action.action_type == _SC3_ACTION and action.status == 'executed' and
            action.target == lab_path):
            return dict(ok=True, incident_id=incident.id, event_id=event.id,
                        event_type=event.event_type, risk_level=incident.severity,
                        detected=True, incident_status='resolved', action_id=action.id,
                        action_type=_SC3_ACTION, action_status='executed',
                        verification='lab_sc3_posix_mode_0444_sha256',
                        lab_file=lab_path, file_mode='0444',
                        already_completed=True)
        raise HTTPException(409, 'SC3 figura resuelto sin evidencia defensiva consistente')
    if incident.status not in ('open', 'investigating'):
        raise HTTPException(409, 'SC3 no admite autocierre en el estado actual')
    if action is not None:
        raise HTTPException(409, 'SC3 ya contiene otra acción; revisar antes de reintentar')

    required = {'workflow_status', 'threat_status', 'resolved_at',
                'resolution_reason', 'resolution_evidence'}
    present = {c['name'] for c in inspect(db.get_bind()).get_columns('incidents', schema='public')}
    if not required.issubset(present):
        raise HTTPException(409, 'Faltan columnas obligatorias de cierre en incidents')

    now = datetime.now(timezone.utc)
    action = ResponseAction(
        incident_id=incident.id,
        action_type=_SC3_ACTION,
        target=lab_path,
        status='executed',
        reversible=True,
        duration_seconds=None,
        reason=(
            'SC3 LAB: protección de archivo señuelo en el filesystem de WSL; '
            'se retiraron permisos de escritura con Python os.chmod(0o444) '
            'y se comprobó el modo y hash SHA-256. No se verificó Wazuh FIM.'
        ),
        result=(
            '[SC3_LAB_FILESYSTEM] Escenario benigno iniciado desde Gisela por Ethernet.\n'
            '[LAB-FILE-CHANGED] Modificación controlada de archivo señuelo: ' + lab_path + '\n'
            '[LAB-SHA256-INITIAL] ' + initial_sha + '\n'
            '[LAB-SHA256-CHANGED] ' + changed_sha + '\n'
            '[LAB-PROTECTION] Python os.chmod(0o444) sobre archivo señuelo exclusivo.\n'
            '[LAB-VERIFIED] stat.S_IMODE = 0o444 y SHA256 del contenido sin cambios.\n'
            '[LAB-LIMITATION] Solo permisos UNIX del señuelo; usuarios con privilegios root pueden modificarlos.\n'
            '[LAB-LIMITATION] No es una alerta Wazuh FIM ni protege otros archivos del host.'
        ),
        executed_at=now,
    )
    db.add(action)

    details['lab_autoclosed'] = True
    details['lab_verification'] = _SC3_PROOF
    details['lab_verification_at'] = now.isoformat()
    event.details = details

    evidence = {
        'mode': 'simulated_lab',
        'scenario': 'sc3',
        'proof': _SC3_PROOF,
        'proof_source': 'trusted_local_receiver_and_local_lab_file_stat',
        'run_id': data.run_id,
        'event_id': event.id,
        'incident_id': incident.id,
        'action_type': _SC3_ACTION,
        'receiver_ip': data.receiver_ip,
        'receiver_port': data.receiver_port,
        'observed_peer': data.observed_peer,
        'receiver_demo_file_sha256_before': data.receiver_file_before_sha256,
        'receiver_demo_file_sha256_after': data.receiver_file_after_sha256,
        'backend_lab_file': lab_path,
        'backend_lab_file_sha256_before': initial_sha,
        'backend_lab_file_sha256_after': changed_sha,
        'backend_file_mode': '0444',
        'verified_at': now.isoformat(),
        'root_can_override_file_permissions': True,
        'wazuh_sensor_confirmed': False,
    }
    db.execute(text('''
        UPDATE public.incidents
           SET status = 'resolved',
               threat_status = 'contained',
               workflow_status = 'closed',
               resolved_at = :closed_at,
               resolution_reason = :reason,
               resolution_evidence = CAST(:evidence AS jsonb)
         WHERE id = :iid
    '''), {
        'iid': incident.id,
        'closed_at': now,
        'reason': (
            'SC3 LAB: el backend alteró un archivo señuelo exclusivo en WSL, '
            'retiró bits de escritura con os.chmod(0o444) y verificó modo '
            'y SHA-256. No hay detección Wazuh FIM verificada.'
        ),
        'evidence': json.dumps(evidence, ensure_ascii=False),
    })
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(action)
    db.refresh(incident)
    return dict(ok=True, incident_id=incident.id, event_id=event.id,
                event_type=event.event_type, risk_level=incident.severity,
                detected=True, incident_status=incident.status, action_id=action.id,
                action_type=action.action_type, action_status=action.status,
                verification='lab_sc3_posix_mode_0444_sha256',
                lab_file=lab_path, file_mode='0444',
                already_completed=False)
# Fin SC3.

# =====================================================================
# SC4 — Operación administrativa DEMO denegada (SIN sudo real).
# Este escenario comprueba un control de autorización de aplicación,
# no que se haya ejecutado ni explotado una elevación real en Ubuntu.
# =====================================================================
from app.models.incident_mitre import IncidentMitre as _SC4IncidentMitre
from app.models.notification import Notification as _SC4Notification

_SC4_ACTION = 'LAB_PRIVILEGE_DENY'
_SC4_PROOF = 'SC4_RECEIVER_DENIED_LAB_ADMIN_OPERATION'
_SC4_OPERATION = 'lab_admin_write'
_SC4_ALLOWED_ROLES = frozenset(('admin', 'engineer'))


def _sc4_can_perform_operation(lab_role: str, operation: str) -> bool:
    """Puerta de permisos SOLO para la operación ficticia de SC4.

    No consulta grupos/sudoers, no afecta usuarios reales ni archivos del host.
    """
    return operation == _SC4_OPERATION and lab_role in _SC4_ALLOWED_ROLES


class SC4VerifiedCompletion(BaseModel):
    run_id: str = Field(pattern=r'^PRUEBA-SC4-[a-f0-9]{16}$', max_length=27)
    observed_peer: str = Field(pattern=r'^192\.168\.77\.2$')
    receiver_ip: str = Field(pattern=r'^192\.168\.77\.1$')
    receiver_port: int = Field(ge=8787, le=8787)
    denied_attempts: int = Field(ge=2, le=2)
    denied_http_status: int = Field(ge=403, le=403)
    principal: str = Field(pattern=r'^priv_demo$')
    operation: str = Field(pattern=r'^lab_admin_write$')
    proof: str = Field(pattern=r'^SC4_RECEIVER_DENIED_LAB_ADMIN_OPERATION$')


@router.post('/scenarios/sc4/verified-completion')
def complete_sc4_verified(
    data: SC4VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles('admin', 'engineer')),
):
    """Crea y cierra un incidente auditable de una prueba SC4 rechazada.

    A diferencia de lab.py/sc4, NO ejecuta una simulación de sudo exitoso,
    NO genera TEMPORARY_ACCOUNT_LOCK y NO permite que ningún bridge de
    respuesta bloquee la cuenta Unix priv_demo.
    """
    if os.getenv('CYBERSHIELD_LAB_AUTOCLOSE', '0') != '1':
        raise HTTPException(403, 'Autocierre de laboratorio deshabilitado')

    # La prueba se limita al receptor local con dos rechazos HTTP 403. El
    # backend evalúa por separado la misma regla de autorización demo.
    if _sc4_can_perform_operation('viewer', data.operation):
        raise HTTPException(409, 'El control SC4 no está rechazando el rol de prueba')
    if not _sc4_can_perform_operation('admin', data.operation):
        raise HTTPException(409, 'SC4: la operación de laboratorio no está bien definida')

    # Verificación de esquema ANTES de cualquier escritura.
    columns = {c['name'] for c in inspect(db.get_bind()).get_columns('incidents', schema='public')}
    required = {'workflow_status', 'threat_status', 'resolved_at',
                'resolution_reason', 'resolution_evidence'}
    if not required.issubset(columns):
        raise HTTPException(409, 'SC4: faltan columnas obligatorias de cierre')

    # Una misma ejecución no puede crear incidentes duplicados.
    previous = (db.query(Event)
                .filter(Event.event_type == 'privilege_escalation',
                        Event.source == 'lab',
                        Event.details['lab_scenario'].astext == 'sc4',
                        Event.details['lab_run_id'].astext == data.run_id)
                .order_by(Event.id.desc()).first())
    if previous is not None:
        old_details = dict(previous.details or {})
        incident = (db.query(Incident).filter(Incident.event_id == previous.id)
                    .with_for_update().first())
        action = (db.query(ResponseAction)
                  .filter(ResponseAction.incident_id == incident.id)
                  .order_by(ResponseAction.id.desc()).first()) if incident else None
        workflow = db.execute(text('SELECT workflow_status FROM public.incidents WHERE id=:id'),
                              {'id': incident.id}).scalar_one_or_none() if incident else None
        if (incident is None or incident.status != 'resolved' or workflow != 'closed'
                or action is None or action.action_type != _SC4_ACTION
                or action.status != 'executed'
                or old_details.get('lab_operator_user_id') != current_user.id
                or str(previous.source_ip) != data.observed_peer
                or old_details.get('lab_receiver_ip') != data.receiver_ip
                or old_details.get('lab_run_id') != data.run_id
                or old_details.get('denied_http_status') != data.denied_http_status):
            raise HTTPException(409, 'SC4: ejecución existente sin evidencia de cierre coherente')
        return dict(ok=True, incident_id=incident.id, event_id=previous.id,
                    event_type=previous.event_type, risk_level=incident.severity,
                    detected=True, incident_status='resolved', action_id=action.id,
                    action_type=action.action_type, action_status=action.status,
                    verification='lab_sc4_http403_and_role_policy',
                    denied_attempts=2, denied_http_status=403,
                    already_completed=True)

    now = datetime.now(timezone.utc)
    details = {
        'simulation': True,
        'lab_scenario': 'sc4',
        'lab_run_id': data.run_id,
        'lab_operator_user_id': current_user.id,
        'lab_observed_peer': data.observed_peer,
        'lab_receiver_ip': data.receiver_ip,
        'lab_receiver_port': data.receiver_port,
        'lab_verification': data.proof,
        'lab_verification_at': now.isoformat(),
        'lab_autoclosed': True,
        'principal': data.principal,
        'operation': data.operation,
        'lab_principal_role': 'viewer',
        'allowed': False,
        'denied_attempts': data.denied_attempts,
        'denied_http_status': data.denied_http_status,
        # El registro expresa el HECHO: ningún sudo fue ejecutado.
        'sudo_used': False,
        'success': False,
        'authorized': False,
        'wazuh_sensor_confirmed': False,
        'real_linux_account_locked': False,
        'detection_basis': '2_http403_from_authenticated_ethernet_receiver',
    }
    event = Event(
        event_type='privilege_escalation', source='lab', severity='warning',
        source_ip=data.observed_peer, server_id=2, scope='BLOCKED',
        description=(
            'SC4 LAB: dos solicitudes para operación privilegiada ficticia '
            'denegadas con HTTP 403; NO se ejecutó sudo ni se bloqueó '
            'ninguna cuenta del sistema.'
        ),
        details=details,
    )
    try:
        db.add(event)
        db.flush()
        # La regla general no considera incidente un sudo FALLIDO. Para
        # esta demo se crea un incidente informativo de auditoría, WARNING.
        # No se cambia la clasificación de amenazas reales en rules.py.
        incident = Incident(event_id=event.id, status='open', severity='warning')
        db.add(incident)
        db.flush()
        mitre = _SC4IncidentMitre(
            incident_id=incident.id, technique_id='T1548.003',
            technique_name='Sudo and Sudo Caching (candidato de laboratorio)',
            tactic='Privilege Escalation',
            reference_url='https://attack.mitre.org/techniques/T1548/003/',
            is_primary=True,
            notes=(
                'Asociación didáctica de abuso de privilegios: no hay sudo '
                'real, escalación exitosa ni alerta Wazuh confirmada.'
            ),
        )
        db.add(mitre)
        action = ResponseAction(
            incident_id=incident.id, action_type=_SC4_ACTION,
            target='priv_demo:lab_admin_write', status='executed',
            reversible=False, duration_seconds=None,
            reason=(
                'SC4 LAB: el receptor rechazó dos solicitudes HTTP para una '
                'operación administrativa ficticia. La política independiente '
                'del backend también impidió al rol viewer ejecutar esa operación.'
            ),
            result=(
                '[LAB-ETHERNET] '+data.observed_peer+' -> '+data.receiver_ip+':'+str(data.receiver_port)+'\n'
                '[LAB-ATTEMPTS] Dos solicitudes controladas del principal priv_demo.\n'
                '[LAB-HTTP] HTTP 403 en las dos solicitudes a /activity.\n'
                '[LAB-AUTHZ] viewer NO pertenece a {admin,engineer}.\n'
                '[LAB-VERIFIED] Política de autorización del backend: DENY para lab_admin_write.\n'
                '[SCOPE] Únicamente operación ficticia del laboratorio; no hubo sudo real, cambio de usuarios ni bloqueo de cuentas del SO.\n'
                '[SENSOR] No es evidencia de Wazuh ni de elevación real de privilegios.'
            ),
            executed_at=now,
        )
        db.add(action)
        db.add(_SC4Notification(
            incident_id=incident.id, recipient='security_engineer',
            channel='dashboard', status='sent',
            message=(
                'SC4 LAB: intento de privilegios ficticio denegado (HTTP 403), '
                'control verificado y caso de auditoría cerrado automáticamente.'
            ),
            sent_at=now,
        ))
        evidence = {
            'mode': 'simulated_lab',
            'scenario': 'sc4', 'proof': _SC4_PROOF,
            'run_id': data.run_id, 'event_id': event.id,
            'incident_id': incident.id, 'action_type': _SC4_ACTION,
            'source_ip_observed': data.observed_peer,
            'receiver_ip': data.receiver_ip,
            'receiver_port': data.receiver_port,
            'lab_principal': data.principal,
            'lab_role': 'viewer',
            'required_roles': sorted(_SC4_ALLOWED_ROLES),
            'operation': data.operation,
            'denied_attempts': data.denied_attempts,
            'denied_http_status': data.denied_http_status,
            'backend_role_gate_allowed': False,
            'verification': 'lab_sc4_http403_and_role_policy',
            'verified_at': now.isoformat(),
            'sudo_executed': False,
            'wazuh_sensor_confirmed': False,
            'linux_account_modified': False,
        }
        db.execute(text('''
            UPDATE public.incidents
               SET status='resolved', threat_status='contained',
                   workflow_status='closed', resolved_at=:now,
                   resolution_reason=:reason,
                   resolution_evidence=CAST(:evidence AS jsonb)
             WHERE id=:iid
        '''), {
            'iid': incident.id, 'now': now,
            'reason': (
                'SC4 LAB: dos denegaciones HTTP 403 de una operación '
                'administrativa ficticia; política de aplicación verificada. '
                'No se ejecutó sudo ni se afectaron cuentas reales.'
            ),
            'evidence': json.dumps(evidence, ensure_ascii=False),
        })
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(incident)
    db.refresh(action)
    return dict(ok=True, incident_id=incident.id, event_id=event.id,
                event_type=event.event_type, risk_level=incident.severity,
                detected=True, incident_status=incident.status, action_id=action.id,
                action_type=action.action_type, action_status=action.status,
                verification='lab_sc4_http403_and_role_policy',
                denied_attempts=2, denied_http_status=403,
                already_completed=False)
# Fin SC4.

# =====================================================================
# SC5 — Verificación de política de salida en PASARELA HTTP DE LABORATORIO.
# No crea reglas iptables, ni cambia firewall ni activa Suricata real.
# No establece conexión hacia el destino ficticio. Solo deniega proxy.
# =====================================================================
from app.models.incident_mitre import IncidentMitre as _SC5IncidentMitre
from app.models.notification import Notification as _SC5Notification

_SC5_ACTION = 'LAB_EGRESS_POLICY_DENY'
_SC5_PROOF = 'SC5_RECEIVER_DENIED_LAB_EGRESS_PROXY'
_SC5_TARGET = '198.18.0.42:8088'  # bloque de benchmarking, NO se conecta
_SC5_VERIFICATION = 'lab_sc5_proxy_http403_policy_verified'


def _sc5_lab_egress_permitted(target: str) -> bool:
    """Política explícita del PROXY FICTICIO del laboratorio.

    No configura una política OS, Suricata, Wazuh ni el firewall de Windows.
    """
    approved = frozenset(('192.168.77.1:8787',))
    return target in approved


class SC5VerifiedCompletion(BaseModel):
    run_id: str = Field(pattern=r'^PRUEBA-SC5-[a-f0-9]{16}$', max_length=27)
    observed_peer: str = Field(pattern=r'^192\.168\.77\.2$')
    receiver_ip: str = Field(pattern=r'^192\.168\.77\.1$')
    receiver_port: int = Field(ge=8787, le=8787)
    accepted_beacons: int = Field(ge=12, le=12)
    denied_probes: int = Field(ge=1, le=1)
    denied_http_status: int = Field(ge=403, le=403)
    destination: str = Field(pattern=r'^198\.18\.0\.42:8088$', max_length=20)
    proof: str = Field(pattern=r'^SC5_RECEIVER_DENIED_LAB_EGRESS_PROXY$')


@router.post('/scenarios/sc5/verified-completion')
def complete_sc5_verified(
    data: SC5VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles('admin', 'engineer')),
):
    """Audita y cierra el ensayo SC5 de rechazo HTTP del proxy ficticio.

    La API confía en la observación del receptor autenticado; NO interpreta
    este registro como una detección de Suricata o un bloqueo de red real.
    """
    if os.getenv('CYBERSHIELD_LAB_AUTOCLOSE', '0') != '1':
        raise HTTPException(403, 'Autocierre de laboratorio deshabilitado')
    if data.destination != _SC5_TARGET or _sc5_lab_egress_permitted(data.destination):
        raise HTTPException(409, 'El destino SC5 no está restringido por la política LAB')
    if not _sc5_lab_egress_permitted('192.168.77.1:8787'):
        raise HTTPException(409, 'SC5: la lista permitida del laboratorio no está configurada')

    # Verificar compatibilidad con el esquema de cierre, ANTES de escribir.
    columns = {c['name'] for c in inspect(db.get_bind()).get_columns('incidents', schema='public')}
    required = {'workflow_status', 'threat_status', 'resolved_at',
                'resolution_reason', 'resolution_evidence'}
    if not required.issubset(columns):
        raise HTTPException(409, 'SC5: faltan columnas obligatorias para autocierre')

    # Idempotencia: un mismo run_id no debe crear incidentes múltiples.
    previous = (db.query(Event)
                .filter(Event.event_type == 'unusual_outbound_connection',
                        Event.source == 'lab',
                        Event.details['lab_scenario'].astext == 'sc5',
                        Event.details['lab_run_id'].astext == data.run_id)
                .order_by(Event.id.desc()).first())
    if previous is not None:
        details = dict(previous.details or {})
        incident = (db.query(Incident).filter(Incident.event_id == previous.id)
                    .with_for_update().first())
        action = (db.query(ResponseAction)
                  .filter(ResponseAction.incident_id == incident.id)
                  .order_by(ResponseAction.id.desc()).first()) if incident else None
        workflow = db.execute(text('SELECT workflow_status FROM public.incidents WHERE id=:id'),
                              {'id': incident.id}).scalar_one_or_none() if incident else None
        if (incident is None or incident.status != 'resolved' or workflow != 'closed'
                or action is None or action.action_type != _SC5_ACTION
                or action.status != 'executed'
                or details.get('lab_operator_user_id') != current_user.id
                or str(previous.source_ip) != data.observed_peer
                or details.get('lab_receiver_ip') != data.receiver_ip
                or details.get('lab_run_id') != data.run_id
                or details.get('denied_http_status') != data.denied_http_status
                or details.get('destination') != data.destination):
            raise HTTPException(409, 'SC5: ejecución existente sin evidencia de cierre coherente')
        return dict(ok=True, incident_id=incident.id, event_id=previous.id,
                    event_type=previous.event_type, risk_level=incident.severity,
                    detected=True, incident_status='resolved', action_id=action.id,
                    action_type=action.action_type, action_status=action.status,
                    verification=_SC5_VERIFICATION, denied_http_status=403,
                    accepted_beacons=12, denied_probes=1,
                    destination=_SC5_TARGET, already_completed=True)

    now = datetime.now(timezone.utc)
    details = {
        'simulation': True,
        'lab_scenario': 'sc5',
        'lab_run_id': data.run_id,
        'lab_operator_user_id': current_user.id,
        'lab_observed_peer': data.observed_peer,
        'lab_receiver_ip': data.receiver_ip,
        'lab_receiver_port': data.receiver_port,
        'lab_verification': data.proof,
        'lab_verification_at': now.isoformat(),
        'lab_autoclosed': True,
        'requests': data.accepted_beacons,
        'denied_probes': data.denied_probes,
        'denied_http_status': data.denied_http_status,
        'destination': data.destination,
        'destination_allowed': False,
        'proxy_forwarded': False,
        'impact_confirmed': False,
        'suricata_sensor_confirmed': False,
        'firewall_rule_added': False,
        'detection_basis': '12_lab_beacons_plus_1_proxy_http403',
    }
    event = Event(
        event_type='unusual_outbound_connection', source='lab', severity='warning',
        source_ip=data.observed_peer, server_id=2, scope='BLOCKED',
        description=(
            'SC5 LAB: patrón de 12 solicitudes al receptor y un intento de '
            'reenvío por proxy ficticio denegado HTTP 403. No hubo acceso '
            'al destino, firewall del SO ni detección confirmada de Suricata.'
        ),
        details=details,
    )
    try:
        db.add(event)
        db.flush()
        # Auditoría didáctica WARNING: las reglas productivas no se cambian.
        incident = Incident(event_id=event.id, status='open', severity='warning')
        db.add(incident)
        db.flush()
        db.add(_SC5IncidentMitre(
            incident_id=incident.id, technique_id='T1071.001',
            technique_name='Application Layer Protocol: Web Protocols (candidato LAB)',
            tactic='Command and Control',
            reference_url='https://attack.mitre.org/techniques/T1071/001/',
            is_primary=True,
            notes=('Referencia didáctica de patrón HTTP. No hubo conexión '
                   'externa ni comunicación C2 o exfiltración confirmadas.'),
        ))
        action = ResponseAction(
            incident_id=incident.id, action_type=_SC5_ACTION,
            target=_SC5_TARGET, status='executed', reversible=False,
            duration_seconds=None,
            reason=(
                'SC5 LAB: la puerta HTTP del receptor se negó a reenviar '
                'una solicitud al destino de benchmarking no autorizado. '
                'El backend volvió a comprobar la política de salida del laboratorio.'
            ),
            result=(
                '[LAB-ETHERNET] '+data.observed_peer+' -> '+data.receiver_ip+':'+str(data.receiver_port)+'\n'
                '[LAB-BEACONS] 12 peticiones HTTP recibidas por el receptor controlado.\n'
                '[LAB-DESTINATION] '+data.destination+' (únicamente declarado; NUNCA se contactó).\n'
                '[LAB-GATE] HTTP 403, LAB_SC5_EGRESS_DENIED; reenviadas=0.\n'
                '[LAB-POLICY] El backend verificó destino fuera de lista autorizada.\n'
                '[LAB-VERIFIED] Pasarela HTTP ficticia denegó la salida; evidencia recibida y registrada.\n'
                '[LIMITATION] Sin iptables/firewall, sin conexión al destino, sin sensor real Suricata/Wazuh.'
            ),
            executed_at=now,
        )
        db.add(action)
        db.add(_SC5Notification(
            incident_id=incident.id, recipient='security_engineer',
            channel='dashboard', status='sent',
            message=('SC5 LAB: rechazo HTTP 403 de proxy de salida '
                     'verificado; caso didáctico cerrado automáticamente.'),
            sent_at=now,
        ))
        evidence = {
            'mode': 'simulated_lab', 'scenario': 'sc5',
            'proof': _SC5_PROOF, 'run_id': data.run_id,
            'event_id': event.id, 'incident_id': incident.id,
            'action_type': _SC5_ACTION,
            'source_ip_observed': data.observed_peer,
            'receiver_ip': data.receiver_ip,
            'receiver_port': data.receiver_port,
            'accepted_beacons': data.accepted_beacons,
            'denied_probes': data.denied_probes,
            'denied_http_status': data.denied_http_status,
            'declared_destination': data.destination,
            'destination_contacted': False,
            'proxy_forwarded': False,
            'backend_policy_permitted': False,
            'verification': _SC5_VERIFICATION,
            'verified_at': now.isoformat(),
            'firewall_rule_added': False,
            'suricata_sensor_confirmed': False,
        }
        db.execute(text('''
            UPDATE public.incidents
               SET status='resolved', threat_status='contained',
                   workflow_status='closed', resolved_at=:now,
                   resolution_reason=:reason,
                   resolution_evidence=CAST(:evidence AS jsonb)
             WHERE id=:iid
        '''), {
            'iid': incident.id, 'now': now,
            'reason': (
                'SC5 LAB: puerta HTTP de salida denegó una solicitud '
                'de reenvío ficticio con HTTP 403; no se estableció '
                'conexión externa. Contención limitada al laboratorio.'
            ),
            'evidence': json.dumps(evidence, ensure_ascii=False),
        })
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(incident)
    db.refresh(action)
    return dict(ok=True, incident_id=incident.id, event_id=event.id,
                event_type=event.event_type, risk_level=incident.severity,
                detected=True, incident_status=incident.status, action_id=action.id,
                action_type=action.action_type, action_status=action.status,
                verification=_SC5_VERIFICATION, denied_http_status=403,
                accepted_beacons=12, denied_probes=1,
                destination=_SC5_TARGET, already_completed=False)
# Fin SC5.

# =====================================================================
# SC6 — Cuota de transferencia HTTP para datos de demostración.
# NO realiza exfiltración, no toca datos privados ni intercepta tráfico.
# =====================================================================
from app.models.incident_mitre import IncidentMitre as _SC6IncidentMitre
from app.models.notification import Notification as _SC6Notification
import hashlib as _sc6_hashlib

_SC6_ACTION = 'LAB_TRANSFER_QUOTA_DENY'
_SC6_PROOF = 'SC6_RECEIVER_TRANSFER_QUOTA_DENIED'
_SC6_VERIFICATION = 'lab_sc6_synthetic_quota_http403_verified'


def _sc6_demo_payload(index: int) -> bytes:
    return ('DEMO-' + f'{index:04d}' + '-' + 'X' * (8192 - 10)).encode('ascii')


class SC6VerifiedCompletion(BaseModel):
    run_id: str = Field(pattern=r'^PRUEBA-SC6-[a-f0-9]{16}$', max_length=27)
    observed_peer: str = Field(pattern=r'^192\.168\.77\.2$')
    receiver_ip: str = Field(pattern=r'^192\.168\.77\.1$')
    receiver_port: int = Field(ge=8787, le=8787)
    accepted_chunks: int = Field(ge=4, le=4)
    accepted_bytes: int = Field(ge=32768, le=32768)
    sha256_digests: list[str] = Field(min_length=4, max_length=4)
    denied_probes: int = Field(ge=1, le=1)
    denied_http_status: int = Field(ge=403, le=403)
    denied_bytes: int = Field(ge=8192, le=8192)
    proof: str = Field(pattern=r'^SC6_RECEIVER_TRANSFER_QUOTA_DENIED$')


@router.post('/scenarios/sc6/verified-completion')
def complete_sc6_verified(
    data: SC6VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles('admin', 'engineer')),
):
    """SC6 registra una denegación de cuota que vio el receptor autenticado.

    Es una demostración del control HTTP LAB, no una alerta confirmada de
    Suricata o de exfiltración real. No usa /lab/scenarios/sc6/run.
    """
    if os.getenv('CYBERSHIELD_LAB_AUTOCLOSE', '0') != '1':
        raise HTTPException(403, 'Autocierre del laboratorio deshabilitado')
    expected_digests = [_sc6_hashlib.sha256(_sc6_demo_payload(i)).hexdigest()
                        for i in range(1, 5)]
    if data.sha256_digests != expected_digests:
        raise HTTPException(409, 'SC6: huellas de los cuatro fragmentos sintéticos inválidas')
    if data.accepted_chunks * 8192 != data.accepted_bytes:
        raise HTTPException(409, 'SC6: volumen total inconsistente')
    columns = {c['name'] for c in inspect(db.get_bind()).get_columns('incidents', schema='public')}
    required = {'workflow_status', 'threat_status', 'resolved_at',
                'resolution_reason', 'resolution_evidence'}
    if not required.issubset(columns):
        raise HTTPException(409, 'SC6: esquema de cierre no disponible')

    # Idempotencia por ejecución. La correlación productiva sigue intacta.
    previous = (db.query(Event)
                .filter(Event.event_type == 'possible_data_exfiltration',
                        Event.source == 'lab',
                        Event.details['lab_scenario'].astext == 'sc6',
                        Event.details['lab_run_id'].astext == data.run_id)
                .order_by(Event.id.desc()).first())
    if previous is not None:
        old = dict(previous.details or {})
        incident = (db.query(Incident).filter(Incident.event_id == previous.id)
                    .with_for_update().first())
        action = (db.query(ResponseAction)
                  .filter(ResponseAction.incident_id == incident.id)
                  .order_by(ResponseAction.id.desc()).first()) if incident else None
        workflow = db.execute(text('SELECT workflow_status FROM public.incidents WHERE id=:id'),
                              {'id': incident.id}).scalar_one_or_none() if incident else None
        if (incident is None or incident.status != 'resolved' or workflow != 'closed'
                or action is None or action.action_type != _SC6_ACTION
                or action.status != 'executed'
                or old.get('lab_operator_user_id') != current_user.id
                or old.get('lab_run_id') != data.run_id
                or str(previous.source_ip) != data.observed_peer
                or old.get('lab_receiver_ip') != data.receiver_ip
                or old.get('sha256_digests') != data.sha256_digests
                or old.get('accepted_bytes') != data.accepted_bytes
                or old.get('denied_http_status') != data.denied_http_status):
            raise HTTPException(409, 'SC6: ejecución previa sin cierre verificable')
        return dict(ok=True, incident_id=incident.id, event_id=previous.id,
                    event_type=previous.event_type, risk_level=incident.severity,
                    detected=True, incident_status='resolved', action_id=action.id,
                    action_type=action.action_type, action_status=action.status,
                    verification=_SC6_VERIFICATION, accepted_chunks=4,
                    accepted_bytes=32768, denied_bytes=8192,
                    denied_http_status=403, already_completed=True)

    now = datetime.now(timezone.utc)
    details = {
        'simulation': True, 'lab_scenario': 'sc6', 'lab_run_id': data.run_id,
        'lab_operator_user_id': current_user.id,
        'lab_observed_peer': data.observed_peer,
        'lab_receiver_ip': data.receiver_ip,
        'lab_receiver_port': data.receiver_port,
        'lab_verification': data.proof,
        'lab_verification_at': now.isoformat(),
        'lab_autoclosed': True,
        'accepted_chunks': data.accepted_chunks,
        'accepted_bytes': data.accepted_bytes,
        'sha256_digests': data.sha256_digests,
        'denied_probes': data.denied_probes,
        'denied_http_status': data.denied_http_status,
        'denied_bytes': data.denied_bytes,
        'bytes_toserver_total': data.accepted_bytes,
        'bytes_toclient_total': 0,
        'simulation_data_only': True,
        'external_destination_contacted': False,
        'destination_allowed': False,
        'suricata_sensor_confirmed': False,
        'wazuh_sensor_confirmed': False,
        'detection_basis': '4_demo_chunks_sha256_and_http403_quota',
    }
    event = Event(
        event_type='possible_data_exfiltration', source='lab',
        severity='warning', source_ip=data.observed_peer,
        server_id=2, scope='BLOCKED',
        description=(
            'SC6 LAB: cuatro transferencias sintéticas (32768 bytes) y '
            'quinto fragmento rechazado HTTP 403 por cuota. No se envió '
            'ningún archivo privado a servicios externos.'
        ), details=details,
    )
    try:
        db.add(event)
        db.flush()
        incident = Incident(event_id=event.id, severity='warning', status='open')
        db.add(incident)
        db.flush()
        db.add(_SC6IncidentMitre(
            incident_id=incident.id, technique_id='T1041',
            technique_name='Exfiltration Over C2 Channel (candidato LAB)',
            tactic='Exfiltration',
            reference_url='https://attack.mitre.org/techniques/T1041/',
            is_primary=True,
            notes=('Clasificación didáctica de transferencia sintética. '
                   'No hay C2 ni exfiltración real ni alerta Suricata confirmada.'),
        ))
        action = ResponseAction(
            incident_id=incident.id, action_type=_SC6_ACTION,
            target='192.168.77.1:8787/sc6', status='executed',
            reversible=False, duration_seconds=None,
            reason=(
                'SC6 LAB: cuota del receptor alcanzada en 32768 bytes DEMO. '
                'El quinto fragmento idénticamente sintético fue rechazado '
                'por el control HTTP con código 403.'
            ),
            result=(
                '[LAB-ETHERNET] '+data.observed_peer+' -> '+data.receiver_ip+':'+str(data.receiver_port)+'\n'
                '[LAB-TRANSFER] 4 x 8192 bytes sintéticos; total=32768 B; sin lectura de archivos.\n'
                '[LAB-SHA256-1] '+data.sha256_digests[0]+'\n'
                '[LAB-SHA256-2] '+data.sha256_digests[1]+'\n'
                '[LAB-SHA256-3] '+data.sha256_digests[2]+'\n'
                '[LAB-SHA256-4] '+data.sha256_digests[3]+'\n'
                '[LAB-QUOTA] 32768 bytes; quinto bloque=8192 bytes.\n'
                '[LAB-GATE] HTTP 403; LAB_SC6_TRANSFER_QUOTA_DENIED; forwarded=0; stored=0.\n'
                '[LAB-VERIFIED] El backend recalculó SHA-256 de los 4 patrones DEMO.\n'
                '[SCOPE] NO hay archivos reales, destino externo ni prueba Suricata/Wazuh.'
            ),
            executed_at=now,
        )
        db.add(action)
        db.add(_SC6Notification(
            incident_id=incident.id, recipient='security_engineer',
            channel='dashboard', status='sent',
            message='SC6 LAB: transferencia sintética limitada, HTTP 403 verificado y caso cerrado.',
            sent_at=now,
        ))
        evidence = {
            'mode': 'simulated_lab', 'scenario': 'sc6', 'proof': _SC6_PROOF,
            'run_id': data.run_id, 'event_id': event.id,
            'incident_id': incident.id, 'action_type': _SC6_ACTION,
            'source_ip_observed': data.observed_peer,
            'receiver_ip': data.receiver_ip, 'receiver_port': data.receiver_port,
            'accepted_chunks': 4, 'accepted_bytes': 32768,
            'sha256_digests': data.sha256_digests,
            'denied_probes': 1, 'denied_bytes': 8192,
            'denied_http_status': 403, 'forwarded': False,
            'stored': False, 'external_destination_contacted': False,
            'verification': _SC6_VERIFICATION,
            'verified_at': now.isoformat(),
            'suricata_sensor_confirmed': False,
        }
        db.execute(text("""
            UPDATE public.incidents
               SET status='resolved', threat_status='contained',
                   workflow_status='closed', resolved_at=:now,
                   resolution_reason=:reason,
                   resolution_evidence=CAST(:evidence AS jsonb)
             WHERE id=:iid
        """), {
            'iid': incident.id, 'now': now,
            'reason': (
                'SC6 LAB: cuota HTTP de 32768 bytes sintéticos confirmada; '
                'quinto bloque rechazado HTTP 403. No se probó exfiltración real.'
            ),
            'evidence': json.dumps(evidence, ensure_ascii=False),
        })
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(incident)
    db.refresh(action)
    return dict(ok=True, incident_id=incident.id, event_id=event.id,
                event_type=event.event_type, risk_level=incident.severity,
                detected=True, incident_status=incident.status,
                action_id=action.id, action_type=action.action_type,
                action_status=action.status, verification=_SC6_VERIFICATION,
                accepted_chunks=4, accepted_bytes=32768,
                denied_bytes=8192, denied_http_status=403,
                already_completed=False)
# Fin SC6.

# =====================================================================
# SC7 — Detección de cambios masivos de archivos DEMO y guardia HTTP.
# No ejecuta ransomware real, no cifra ni modifica archivos personales.
# =====================================================================
from app.models.incident_mitre import IncidentMitre as _SC7IncidentMitre
from app.models.notification import Notification as _SC7Notification
import hashlib as _sc7_hashlib

_SC7_ACTION = 'LAB_RENAME_GUARD'
_SC7_PROOF = 'SC7_RECEIVER_RENAME_GUARD_DENIED'
_SC7_VERIFICATION = 'lab_sc7_rename_guard_http423_hash_verified'


def _sc7_demo_content(index: int) -> bytes:
    return f'CYBERSHIELD-LAB-SC7\nArchivo ficticio numero {index:02d}. SIN CIFRADO.\n'.encode('ascii')


class SC7VerifiedCompletion(BaseModel):
    run_id: str = Field(pattern=r'^PRUEBA-SC7-[a-f0-9]{16}$', max_length=27)
    observed_peer: str = Field(pattern=r'^192\.168\.77\.2$')
    receiver_ip: str = Field(pattern=r'^192\.168\.77\.1$')
    receiver_port: int = Field(ge=8787, le=8787)
    renamed_files: int = Field(ge=12, le=12)
    sha256_digests: list[str] = Field(min_length=12, max_length=12)
    sentinel_sha256: str = Field(pattern=r'^[a-f0-9]{64}$')
    denied_probes: int = Field(ge=1, le=1)
    denied_http_status: int = Field(ge=423, le=423)
    encrypted_files: int = Field(ge=0, le=0)
    proof: str = Field(pattern=r'^SC7_RECEIVER_RENAME_GUARD_DENIED$')


@router.post('/scenarios/sc7/verified-completion')
def complete_sc7_verified(
    data: SC7VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles('admin', 'engineer')),
):
    """Registra 12 cambios de nombre DEMO y la denegación del 13º.

    El operador autenticado presenta la evidencia calculada por el receptor
    local. Corresponde solo a archivos señuelo: no hay cifrado ni sensor FIM.
    """
    if os.getenv('CYBERSHIELD_LAB_AUTOCLOSE', '0') != '1':
        raise HTTPException(403, 'Autocierre del laboratorio deshabilitado')

    expected_hashes = [_sc7_hashlib.sha256(_sc7_demo_content(i)).hexdigest()
                       for i in range(1, 13)]
    expected_sentinel = _sc7_hashlib.sha256(_sc7_demo_content(13)).hexdigest()
    if data.sha256_digests != expected_hashes or data.sentinel_sha256 != expected_sentinel:
        raise HTTPException(409, 'SC7: huellas SHA-256 de señuelos inválidas')
    columns = {c['name'] for c in inspect(db.get_bind()).get_columns('incidents', schema='public')}
    required = {'workflow_status', 'threat_status', 'resolved_at',
                'resolution_reason', 'resolution_evidence'}
    if not required.issubset(columns):
        raise HTTPException(409, 'SC7: faltan columnas del flujo de cierre')

    previous = (db.query(Event)
                .filter(Event.event_type == 'possible_ransomware_behavior',
                        Event.source == 'lab',
                        Event.details['lab_scenario'].astext == 'sc7',
                        Event.details['lab_run_id'].astext == data.run_id)
                .order_by(Event.id.desc()).first())
    if previous is not None:
        old = dict(previous.details or {})
        incident = (db.query(Incident).filter(Incident.event_id == previous.id)
                    .with_for_update().first())
        action = (db.query(ResponseAction)
                  .filter(ResponseAction.incident_id == incident.id)
                  .order_by(ResponseAction.id.desc()).first()) if incident else None
        workflow = db.execute(text('SELECT workflow_status FROM public.incidents WHERE id=:id'),
                              {'id': incident.id}).scalar_one_or_none() if incident else None
        if (incident is None or incident.status != 'resolved' or workflow != 'closed'
                or action is None or action.action_type != _SC7_ACTION
                or action.status != 'executed'
                or old.get('lab_operator_user_id') != current_user.id
                or old.get('lab_run_id') != data.run_id
                or str(previous.source_ip) != data.observed_peer
                or old.get('lab_receiver_ip') != data.receiver_ip
                or old.get('sha256_digests') != data.sha256_digests
                or old.get('denied_http_status') != data.denied_http_status):
            raise HTTPException(409, 'SC7: ejecución previa sin cierre verificable')
        return dict(ok=True, incident_id=incident.id, event_id=previous.id,
                    event_type=previous.event_type, risk_level=incident.severity,
                    detected=True, incident_status='resolved', action_id=action.id,
                    action_type=action.action_type, action_status=action.status,
                    verification=_SC7_VERIFICATION, renamed_files=12,
                    encrypted_files=0, denied_http_status=423,
                    already_completed=True)

    now = datetime.now(timezone.utc)
    details = {
        'simulation': True, 'lab_scenario': 'sc7', 'lab_run_id': data.run_id,
        'lab_operator_user_id': current_user.id,
        'lab_observed_peer': data.observed_peer,
        'lab_receiver_ip': data.receiver_ip, 'lab_receiver_port': data.receiver_port,
        'lab_verification': data.proof, 'lab_verification_at': now.isoformat(),
        'lab_autoclosed': True,
        'renamed_files': data.renamed_files, 'modified_files': data.renamed_files,
        'sha256_digests': data.sha256_digests,
        'sentinel_sha256': data.sentinel_sha256,
        'denied_probes': data.denied_probes,
        'denied_http_status': data.denied_http_status,
        'encrypted_files': 0,
        'encryption_behavior_confirmed': False,
        'sensor_confirmed_ransomware_like': False,
        'wazuh_sensor_confirmed': False,
        'file_scope': 'Windows TEMP/CyberShield_Lab_8787/ransomware_DEMO_sin_cifrado',
        'detection_basis': '12_demo_renames_hash_intact_and_http423_guard',
    }
    event = Event(
        event_type='possible_ransomware_behavior', source='lab',
        severity='high', source_ip=data.observed_peer,
        server_id=2, scope='IMPACT',
        description=(
            'SC7 LAB: patrón de 12 renombres benignos de archivos DEMO, '
            'sin cifrado. Guardia HTTP rechazó renombre 13 con estado 423; '
            'el archivo señuelo permaneció intacto.'
        ), details=details,
    )
    try:
        db.add(event)
        db.flush()
        incident = Incident(event_id=event.id, severity='high', status='open')
        db.add(incident)
        db.flush()
        db.add(_SC7IncidentMitre(
            incident_id=incident.id,
            technique_id='T1565.001',
            technique_name='Stored Data Manipulation (LAB, sin cifrado)',
            tactic='Impact',
            reference_url='https://attack.mitre.org/techniques/T1565/001/',
            is_primary=True,
            notes=('Asociación didáctica por renombres masivos benignos. '
                   'No hubo ransomware, cifrado T1486 ni detección Wazuh FIM.'),
        ))
        action = ResponseAction(
            incident_id=incident.id,
            action_type=_SC7_ACTION,
            target='192.168.77.1:8787/sc7', status='executed',
            reversible=False, duration_seconds=None,
            reason=(
                'SC7 LAB: guardia del receptor restringió renombres adicionales '
                'después de 12 operaciones benignas. Se comprobó que el '
                'archivo ficticio 13 no cambió y que los 12 archivos originales '
                'conservaron su contenido SHA-256.'
            ),
            result=(
                '[LAB-SOURCE] '+data.observed_peer+' -> '+data.receiver_ip+':'+str(data.receiver_port)+'\n'
                '[LAB-FILES] 12 archivos DEMO renombrados en TEMP; datos idénticos SHA-256.\n'
                '[LAB-HASH-1] '+data.sha256_digests[0]+'\n'
                '[LAB-HASH-12] '+data.sha256_digests[11]+'\n'
                '[LAB-SENTINEL] archivo 13 sin renombrar; SHA-256 '+data.sentinel_sha256+'\n'
                '[LAB-GUARD] 13º intento denegado HTTP 423 (Locked).\n'
                '[LAB-VERIFIED] Receptor releyó archivos desde disco antes del cierre; '
                'backend recalculó los 13 hashes.\n'
                '[SCOPE] 0 archivos cifrados; no hay ataque ransomware real ni Wazuh FIM.'
            ),
            executed_at=now,
        )
        db.add(action)
        db.add(_SC7Notification(
            incident_id=incident.id, recipient='security_engineer',
            channel='dashboard', status='sent',
            message='SC7 LAB: renombres DEMO detenidos con HTTP 423; hashes verificados y cierre automático.',
            sent_at=now,
        ))
        evidence = {
            'mode': 'simulated_lab', 'scenario': 'sc7', 'proof': _SC7_PROOF,
            'run_id': data.run_id, 'event_id': event.id, 'incident_id': incident.id,
            'action_type': _SC7_ACTION,
            'source_ip_observed': data.observed_peer,
            'receiver_ip': data.receiver_ip, 'receiver_port': data.receiver_port,
            'renamed_files': 12, 'sha256_digests': data.sha256_digests,
            'sentinel_sha256': data.sentinel_sha256,
            'denied_probes': 1, 'denied_http_status': 423,
            'encrypted_files': 0, 'wazuh_sensor_confirmed': False,
            'verification': _SC7_VERIFICATION,
            'verified_at': now.isoformat(),
        }
        db.execute(text("""
            UPDATE public.incidents
               SET status='resolved', threat_status='contained',
                   workflow_status='closed', resolved_at=:now,
                   resolution_reason=:reason,
                   resolution_evidence=CAST(:evidence AS jsonb)
             WHERE id=:iid
        """), {
            'iid': incident.id, 'now': now,
            'reason': (
                'SC7 LAB: 12 renombres de archivos señuelo, contenido sin cifrar; '
                'el renombre número 13 fue bloqueado HTTP 423 y verificado. '
                'No demuestra contención real de ransomware.'
            ),
            'evidence': json.dumps(evidence, ensure_ascii=False),
        })
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(incident)
    db.refresh(action)
    return dict(ok=True, incident_id=incident.id, event_id=event.id,
                event_type=event.event_type, risk_level=incident.severity,
                detected=True, incident_status=incident.status,
                action_id=action.id, action_type=action.action_type,
                action_status=action.status, verification=_SC7_VERIFICATION,
                renamed_files=12, encrypted_files=0,
                denied_http_status=423, already_completed=False)
# Fin SC7.

# =====================================================================
# SC8 — Intento de movimiento lateral FICTICIO DENEGADO por política LAB.
# No se utiliza SSH, no se contactan otros hosts, no hay escalada real.
# =====================================================================
from app.models.incident_mitre import IncidentMitre as _SC8IncidentMitre
from app.models.notification import Notification as _SC8Notification

_SC8_ACTION = 'LAB_LATERAL_SSH_DENY'
_SC8_TARGET = 'lab-peer-02.internal.invalid:22'  # .invalid nunca se contacta
_SC8_PROOF = 'SC8_RECEIVER_DENIED_TWO_FICTITIOUS_SSH_PIVOTS'
_SC8_VERIFICATION = 'lab_sc8_two_http403_fictitious_ssh_pivots_verified'


def _sc8_allowed_in_fake_lab(role: str, target: str, protocol: str) -> bool:
    """Política DIDÁCTICA; no configura SSH, firewall ni redes."""
    return (role == 'admin' and target == 'lab-peer-01.internal.invalid:22'
            and protocol == 'ssh')


class SC8VerifiedCompletion(BaseModel):
    run_id: str = Field(pattern=r'^PRUEBA-SC8-[a-f0-9]{16}$', max_length=27)
    observed_peer: str = Field(pattern=r'^192\.168\.77\.2$')
    receiver_ip: str = Field(pattern=r'^192\.168\.77\.1$')
    receiver_port: int = Field(ge=8787, le=8787)
    discovery_requests: int = Field(ge=8, le=8)
    denied_attempts: int = Field(ge=2, le=2)
    denied_http_status: int = Field(ge=403, le=403)
    destination: str = Field(pattern=r'^lab-peer-02\.internal\.invalid:22$', max_length=35)
    protocol: str = Field(pattern=r'^ssh$')
    principal: str = Field(pattern=r'^lab_guest$')
    forwarded: bool = Field()
    ssh_session_created: bool = Field()
    proof: str = Field(pattern=r'^SC8_RECEIVER_DENIED_TWO_FICTITIOUS_SSH_PIVOTS$')


@router.post('/scenarios/sc8/verified-completion')
def complete_sc8_verified(
    data: SC8VerifiedCompletion,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles('admin', 'engineer')),
):
    """Guarda intento lateral DEMO bloqueado, no movimiento lateral confirmado.

    A diferencia de /lab/scenarios/sc8/run, no crea afirmaciones de login
    exitoso ni deja activos bridges de restricción SSH reales.
    """
    if os.getenv('CYBERSHIELD_LAB_AUTOCLOSE', '0') != '1':
        raise HTTPException(403, 'Autocierre del laboratorio deshabilitado')
    if data.forwarded is not False or data.ssh_session_created is not False:
        raise HTTPException(409, 'SC8: la prueba no puede reportar reenvío ni sesión SSH')
    if (data.destination != _SC8_TARGET
            or _sc8_allowed_in_fake_lab('viewer', data.destination, data.protocol)):
        raise HTTPException(409, 'SC8: el destino ficticio no está restringido')
    if not _sc8_allowed_in_fake_lab('admin', 'lab-peer-01.internal.invalid:22', 'ssh'):
        raise HTTPException(409, 'SC8: la política ficticia de laboratorio está incompleta')

    columns = {c['name'] for c in inspect(db.get_bind()).get_columns('incidents', schema='public')}
    required = {'workflow_status', 'threat_status', 'resolved_at',
                'resolution_reason', 'resolution_evidence'}
    if not required.issubset(columns):
        raise HTTPException(409, 'SC8: faltan columnas de cierre')

    previous = (db.query(Event)
                .filter(Event.event_type == 'possible_lateral_movement',
                        Event.source == 'lab',
                        Event.details['lab_scenario'].astext == 'sc8',
                        Event.details['lab_run_id'].astext == data.run_id)
                .order_by(Event.id.desc()).first())
    if previous is not None:
        old = dict(previous.details or {})
        incident = (db.query(Incident).filter(Incident.event_id == previous.id)
                    .with_for_update().first())
        action = (db.query(ResponseAction)
                  .filter(ResponseAction.incident_id == incident.id)
                  .order_by(ResponseAction.id.desc()).first()) if incident else None
        workflow = db.execute(text('SELECT workflow_status FROM public.incidents WHERE id=:id'),
                              {'id': incident.id}).scalar_one_or_none() if incident else None
        if (incident is None or incident.status != 'resolved' or workflow != 'closed'
                or action is None or action.action_type != _SC8_ACTION
                or action.status != 'executed'
                or old.get('lab_operator_user_id') != current_user.id
                or old.get('lab_run_id') != data.run_id
                or old.get('destination') != data.destination
                or old.get('denied_http_status') != data.denied_http_status
                or old.get('denied_attempts') != 2
                or old.get('ssh_session_created') is not False
                or str(previous.source_ip) != data.observed_peer):
            raise HTTPException(409, 'SC8: ejecución previa sin cierre coherente')
        return dict(ok=True, incident_id=incident.id, event_id=previous.id,
                    event_type=previous.event_type, risk_level=incident.severity,
                    detected=True, incident_status='resolved', action_id=action.id,
                    action_type=action.action_type, action_status=action.status,
                    verification=_SC8_VERIFICATION, discovery_requests=8,
                    denied_attempts=2, denied_http_status=403,
                    destination=_SC8_TARGET, forwarded=False,
                    ssh_session_created=False, already_completed=True)

    now = datetime.now(timezone.utc)
    details = {
        'simulation': True, 'lab_scenario': 'sc8', 'lab_run_id': data.run_id,
        'lab_operator_user_id': current_user.id,
        'lab_observed_peer': data.observed_peer,
        'lab_receiver_ip': data.receiver_ip, 'lab_receiver_port': data.receiver_port,
        'lab_verification': data.proof, 'lab_verification_at': now.isoformat(),
        'lab_autoclosed': True, 'discovery_requests': 8,
        'denied_attempts': 2, 'denied_http_status': 403,
        'destination': data.destination, 'protocol': 'ssh', 'principal': 'lab_guest',
        'principal_role': 'viewer', 'pair_authorized': False,
        'forwarded': False, 'ssh_session_created': False,
        'login_successful': False, 'success': False,
        'ssh_connection_attempted': False,
        'wazuh_sensor_confirmed': False, 'firewall_rule_added': False,
        'detection_basis': '8_demo_inventory_requests_plus_2_http403_pivot_denials',
    }
    event = Event(
        event_type='possible_lateral_movement', source='lab',
        severity='warning', source_ip=data.observed_peer, server_id=2,
        scope='BLOCKED',
        description=(
            'SC8 LAB: 8 solicitudes de descubrimiento ficticio y 2 intentos '
            'de salto SSH simulado a otro nodo de demostración rechazados '
            'HTTP 403. Sin sesión SSH, conexión al destino o movimiento lateral real.'
        ), details=details,
    )
    try:
        db.add(event)
        db.flush()
        # El evento detenido es solo de auditoría WARNING; no modificar
        # reglas productivas que exigen SSH real exitoso para T1021.004.
        incident = Incident(event_id=event.id, status='open', severity='warning')
        db.add(incident)
        db.flush()
        db.add(_SC8IncidentMitre(
            incident_id=incident.id, technique_id='T1021.004',
            technique_name='Remote Services: SSH (candidato LAB, denegado)',
            tactic='Lateral Movement',
            reference_url='https://attack.mitre.org/techniques/T1021/004/',
            is_primary=True,
            notes=('Clasificación didáctica de salto SSH ficticio DENEGADO. '
                   'No hubo sesión SSH ni desplazamiento lateral confirmado.'),
        ))
        action = ResponseAction(
            incident_id=incident.id, action_type=_SC8_ACTION,
            target=_SC8_TARGET, status='executed',
            reversible=False, duration_seconds=None,
            reason=(
                'SC8 LAB: el gateway HTTP negó dos solicitudes de acceso lateral '
                'a un nodo .invalid de demostración. El backend verificó '
                'por separado la política ficticia de origen y destino.'
            ),
            result=(
                '[LAB-ETHERNET] '+data.observed_peer+' -> '+data.receiver_ip+':'+str(data.receiver_port)+'\n'
                '[LAB-DISCOVERY] 8 consultas a inventario ficticio, sin puertos SSH abiertos.\n'
                '[LAB-DESTINATION] '+data.destination+' (.invalid, NUNCA contactado).\n'
                '[LAB-ATTEMPTS] 2 saltos SSH ficticios rechazados por el receptor.\n'
                '[LAB-GATE] HTTP 403 en ambos intentos, 0 conexiones reenviadas.\n'
                '[LAB-VERIFIED] Backend ratificó la denegación para rol viewer y destino 02.\n'
                '[SCOPE] No se creó sesión SSH, no hubo login exitoso ni movimiento lateral real.\n'
                '[SENSOR] Sin evento real Wazuh ni reglas firewall.'
            ), executed_at=now,
        )
        db.add(action)
        db.add(_SC8Notification(
            incident_id=incident.id, recipient='security_engineer',
            channel='dashboard', status='sent',
            message=('SC8 LAB: dos intentos de salto SSH ficticio denegados '
                     'HTTP 403; evidencia y resolución automática.'),
            sent_at=now,
        ))
        evidence = {
            'mode': 'simulated_lab', 'scenario': 'sc8', 'proof': _SC8_PROOF,
            'run_id': data.run_id, 'event_id': event.id, 'incident_id': incident.id,
            'action_type': _SC8_ACTION, 'source_ip_observed': data.observed_peer,
            'receiver_ip': data.receiver_ip, 'receiver_port': data.receiver_port,
            'discovery_requests': 8, 'denied_attempts': 2,
            'denied_http_status': 403, 'destination': _SC8_TARGET,
            'principal_role': 'viewer', 'backend_role_gate_allowed': False,
            'forwarded': False, 'ssh_session_created': False,
            'wazuh_sensor_confirmed': False, 'firewall_rule_added': False,
            'verification': _SC8_VERIFICATION, 'verified_at': now.isoformat(),
        }
        db.execute(text("""
            UPDATE public.incidents
               SET status='resolved', threat_status='contained',
                   workflow_status='closed', resolved_at=:now,
                   resolution_reason=:reason,
                   resolution_evidence=CAST(:evidence AS jsonb)
             WHERE id=:iid
        """), {
            'iid': incident.id, 'now': now,
            'reason': ('SC8 LAB: 8 consultas ficticias de inventario y 2 intentos '
                       'SSH simulados bloqueados con HTTP 403. No hubo acceso '
                       'SSH real ni desplazamiento lateral.'),
            'evidence': json.dumps(evidence, ensure_ascii=False),
        })
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(incident)
    db.refresh(action)
    return dict(ok=True, incident_id=incident.id, event_id=event.id,
                event_type=event.event_type, risk_level=incident.severity,
                detected=True, incident_status=incident.status,
                action_id=action.id, action_type=action.action_type,
                action_status=action.status, verification=_SC8_VERIFICATION,
                discovery_requests=8, denied_attempts=2, denied_http_status=403,
                destination=_SC8_TARGET, forwarded=False,
                ssh_session_created=False, already_completed=False)
# Fin SC8.
