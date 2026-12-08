from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.core.auth_dependencies import require_roles
from app.models.incident import Incident
from app.models.event import Event
from app.models.incident_mitre import IncidentMitre
from app.models.response_action import ResponseAction
from app.schemas.incident import IncidentStatusUpdate
from app.cybersecurity.investigation import get_investigation_guide


router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
)


@router.get("")
def list_incidents(
    db: Session = Depends(get_db),
):
    rows = (
        db.query(Incident, Event)
        .join(
            Event,
            Event.id == Incident.event_id,
        )
        .order_by(Incident.id.desc())
        .all()
    )

    # -----------------------------------------------------
    # EVENTOS CORRELACIONADOS
    #
    # event_service guarda correlated_incident_id dentro
    # de Event.details para el evento primario y todos los
    # eventos relacionados con el mismo incidente.
    #
    # Se calcula de forma agregada para evitar una consulta
    # adicional por cada incidente.
    # -----------------------------------------------------

    correlation_id = Event.details.op("->>")(
        "correlated_incident_id"
    )

    correlation_rows = (
        db.query(
            correlation_id.label("incident_id"),
            func.count(Event.id).label("count"),
        )
        .filter(
            correlation_id.isnot(None)
        )
        .group_by(
            correlation_id
        )
        .all()
    )

    correlation_counts = {}

    for row in correlation_rows:
        try:
            correlation_counts[
                int(row.incident_id)
            ] = int(row.count)
        except (TypeError, ValueError):
            continue

    # -----------------------------------------------------
    # CARGA MASIVA DE RELACIONES
    #
    # Antes se ejecutaban 2 consultas adicionales POR
    # INCIDENTE:
    #   - IncidentMitre
    #   - ResponseAction
    #
    # Con cientos de incidentes esto generaba un N+1.
    #
    # Ahora recuperamos ambas colecciones en solo
    # 2 consultas totales y construimos índices en memoria.
    # -----------------------------------------------------

    incident_ids = [
        incident.id
        for incident, _event in rows
    ]

    mitre_by_incident = {}
    response_by_incident = {}

    if incident_ids:
        mitre_rows = (
            db.query(IncidentMitre)
            .filter(
                IncidentMitre.incident_id.in_(
                    incident_ids
                )
            )
            .order_by(
                IncidentMitre.incident_id.asc(),
                IncidentMitre.is_primary.desc(),
                IncidentMitre.id.asc(),
            )
            .all()
        )

        for mitre_item in mitre_rows:
            # El orden garantiza que el primero sea:
            # 1. primary=True
            # 2. menor ID en caso de empate
            mitre_by_incident.setdefault(
                mitre_item.incident_id,
                mitre_item,
            )

        response_rows = (
            db.query(ResponseAction)
            .filter(
                ResponseAction.incident_id.in_(
                    incident_ids
                )
            )
            .order_by(
                ResponseAction.incident_id.asc(),
                ResponseAction.id.desc(),
            )
            .all()
        )

        for response_item in response_rows:
            # El primero por incidente es la acción
            # más reciente, igual que el .first()
            # anterior ordenado por id DESC.
            response_by_incident.setdefault(
                response_item.incident_id,
                response_item,
            )

    result = []

    for incident, event in rows:
        guide = get_investigation_guide(
            event.event_type
        )

        mitre = mitre_by_incident.get(
            incident.id
        )

        response_action = (
            response_by_incident.get(
                incident.id
            )
        )

        result.append({
            "id": incident.id,
            "event_id": incident.event_id,
            "correlated_events_count": max(
                1,
                correlation_counts.get(
                    incident.id,
                    0,
                ),
            ),
            "event_type": event.event_type,
            "source": event.source,
            "source_ip": (
                str(event.source_ip)
                if event.source_ip
                else None
            ),
            "server_id": event.server_id,
            "user": (
                (event.details or {}).get("user")
                or (event.details or {}).get("destination_user")
                or (event.details or {}).get("srcuser")
            ),
            "severity": incident.severity,
            "status": incident.status,
            "created_at": incident.created_at,

            "mitre": {
                "id": mitre.id,
                "technique_id": mitre.technique_id,
                "technique_name": mitre.technique_name,
                "tactic": mitre.tactic,
                "reference_url": mitre.reference_url,
                "is_primary": mitre.is_primary,
                "notes": mitre.notes,
            }
            if mitre
            else None,

            "response_action": {
                "id": response_action.id,
                "action_type": response_action.action_type,
                "target": response_action.target,
                "status": response_action.status,
                "reversible": response_action.reversible,
                "duration_seconds": (
                    response_action.duration_seconds
                ),
                "reason": response_action.reason,
                "result": response_action.result,
                "created_at": response_action.created_at,
                "executed_at": response_action.executed_at,
                "rolled_back_at": (
                    response_action.rolled_back_at
                ),
            }
            if response_action
            else None,

            "recommendation": guide[
                "recommendation"
            ],

            "investigation_steps": guide[
                "investigation_steps"
            ],

            "resolution_criteria": guide[
                "resolution_criteria"
            ],
        })

    return result


@router.patch("/{incident_id}/status")
def update_incident_status(
    incident_id: int,
    data: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    _current_user = Depends(
        require_roles("admin", "engineer")
    ),
):
    incident = (
        db.query(Incident)
        .filter(
            Incident.id == incident_id
        )
        .with_for_update()
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incidente no encontrado",
        )

    # Los incidentes con flujo nuevo deben respetar
    # el procedimiento de cierre con evidencias.
    workflow = getattr(incident, "workflow_status", None)

    if workflow is None:
        # El modelo antiguo no declara workflow_status.
        # Consultamos el campo real en PostgreSQL.
        from sqlalchemy import text

        workflow = db.execute(
            text("""
                SELECT workflow_status
                FROM public.incidents
                WHERE id = :iid
            """),
            {"iid": incident_id},
        ).scalar_one()

    if workflow is not None:
        if data.status == "resolved" and workflow != "closed":
            raise HTTPException(
                status_code=409,
                detail=(
                    "El incidente debe completar su flujo "
                    "de cierre con evidencias antes "
                    "de marcarse como resuelto"
                ),
            )

        if workflow == "closed" and data.status != "resolved":
            raise HTTPException(
                status_code=409,
                detail=(
                    "No se puede reabrir un flujo cerrado "
                    "mediante la actualización de estado"
                ),
            )

    incident.status = data.status

    try:
        db.commit()
        db.refresh(incident)

    except Exception:
        db.rollback()
        raise

    return {
        "success": True,
        "message": (
            "Estado del incidente actualizado"
        ),
        "incident": {
            "id": incident.id,
            "event_id": incident.event_id,
            "severity": incident.severity,
            "status": incident.status,
            "created_at": incident.created_at,
        },
    }
@router.get("/{incident_id}/evidence")
def get_incident_evidence(
    incident_id: int,
    db: Session = Depends(get_db),
):
    incident = (
        db.query(Incident)
        .filter(
            Incident.id == incident_id
        )
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incidente no encontrado",
        )

    event = (
        db.query(Event)
        .filter(
            Event.id == incident.event_id
        )
        .first()
    )

    if not event:
        raise HTTPException(
            status_code=404,
            detail="Evento asociado no encontrado",
        )

    mitre = (
        db.query(IncidentMitre)
        .filter(
            IncidentMitre.incident_id
            == incident.id
        )
        .order_by(
            IncidentMitre.is_primary.desc(),
            IncidentMitre.id.asc(),
        )
        .first()
    )

    response_action = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.incident_id
            == incident.id
        )
        .order_by(
            ResponseAction.id.desc()
        )
        .first()
    )

    details = event.details or {}

    # =========================================================
    # ESTADO VISUAL PARA FRONTEND
    # =========================================================

    if incident.status == "resolved":
        evidence_status = "CONTAINED"

    elif incident.status == "escalated":
        evidence_status = "FAILED"

    elif (
        response_action
        and response_action.status
        in (
            "pending",
            "approved",
        )
    ):
        evidence_status = "RESPONDING"

    elif (
        response_action
        and response_action.status == "failed"
    ):
        evidence_status = "FAILED"

    else:
        evidence_status = "DETECTED"

    # =========================================================
    # TIMELINE
    # =========================================================

    timeline = [
        {
            "stage": "DETECTED",
            "timestamp": incident.created_at,
            "completed": True,
        }
    ]

    if response_action:
        timeline.append({
            "stage": "RESPONDING",
            "timestamp": response_action.created_at,
            "completed": True,
        })

        if response_action.status in (
            "executed",
            "rolled_back",
        ):
            timeline.append({
                "stage": "CONTAINED",
                "timestamp": (
                    response_action.executed_at
                    or response_action.created_at
                ),
                "completed": True,
            })

        elif response_action.status == "failed":
            timeline.append({
                "stage": "FAILED",
                "timestamp": (
                    response_action.executed_at
                    or response_action.created_at
                ),
                "completed": True,
            })

    # =========================================================
    # RESPUESTA DEFENSIVA
    # =========================================================

    response_payload = None

    if response_action:
        action_type = (
            response_action.action_type
        )

        target = str(
            response_action.target or ""
        )

        tool = "CyberShield"

        command_display = None
        verification_command = None
        rollback_command = None

        # -----------------------------------------------------
        # Fuerza bruta SSH
        # La ejecución real la realiza Wazuh Active Response.
        # -----------------------------------------------------
        # Inicio de respuesta verificada SC1: receptor HTTP de laboratorio.
        if action_type == "LAB_HTTP_RATE_LIMIT":
            tool = "CyberShield Lab Receiver / limitador HTTP aislado"
            command_display = (
                "Receptor Ethernet /activity: HTTP 429 tras doce intentos ficticios"
            )
            verification_command = (
                "Receptor verifico rechazo HTTP 429 al decimotercero intento"
            )
        # Fin de respuesta verificada SC1.
        elif action_type == "BLOCK_SOURCE_IP":
            tool = (
                "Wazuh Active Response / firewall-drop"
            )

            command_display = (
                "Wazuh Active Response: "
                f"firewall-drop ADD {target}"
            )

            rollback_command = (
                "Wazuh Active Response: "
                f"firewall-drop DELETE {target}"
            )

        # -----------------------------------------------------
        # Abuso / escalación de privilegios
        # Bridge ejecutado con privilegios root.
        # -----------------------------------------------------
        elif action_type == "LAB_PRIVILEGE_DENY":
            # SC4: puerta de permisos HTTP del laboratorio, NO usermod/sudo.
            tool = "CyberShield SC4 Lab / HTTP permission gate"
            command_display = (
                "LAB AUTHZ: DENY principal=priv_demo "
                "operation=lab_admin_write role=viewer"
            )
            verification_command = (
                "LAB: HTTP 403 x2 y backend role gate == DENY"
            )

        elif action_type == "LAB_EGRESS_POLICY_DENY":
            # SC5: proxy HTTP ficticio, nunca iptables ni Suricata.
            tool = "CyberShield SC5 Lab / HTTP egress policy gate"
            command_display = (
                "LAB EGRESS PROXY: DENY declared_destination="
                f"{target}; HTTP 403; forwarded=0"
            )
            verification_command = (
                "LAB: 12 HTTP beacons + 1 HTTP 403 de proxy; "
                "comprobar política de salida del laboratorio"
            )

        elif action_type == "LAB_TRANSFER_QUOTA_DENY":
            # SC6: cuota sobre datos sintéticos del receptor; no bloqueo externo.
            tool = "CyberShield SC6 Lab / HTTP data-transfer quota"
            command_display = (
                "LAB SC6 QUOTA: 32768 B allowed; block next 8192 B with HTTP 403"
            )
            verification_command = (
                "LAB SC6: 4 SHA-256 DEMO verificados; "
                "quinto bloque rechazado HTTP 403, sin reenvío externo"
            )

        elif action_type == "LAB_RENAME_GUARD":
            # SC7 solo rechaza renombres ficticios en receptor HTTP.
            tool = "CyberShield SC7 Lab / HTTP rename guard"
            command_display = (
                "LAB SC7 RENAME-GUARD: 12 renombres DEMO; denegar intento 13 HTTP 423"
            )
            verification_command = (
                "LAB SC7: SHA-256 de 12 archivos intactos y señuelo 13 sin renombrar"
            )

        elif action_type == "LAB_LATERAL_SSH_DENY":
            # SC8 solo verifica restricción de salto SSH simulado en HTTP LAB.
            tool = "CyberShield SC8 Lab / fictitious lateral SSH gate"
            command_display = (
                "LAB SC8: 8 consultas DEMO y 2 intentos SSH ficticios denegados HTTP 403"
            )
            verification_command = (
                "LAB SC8: backend verifica política viewer + destino .invalid; sin SSH real"
            )

        elif action_type == "TEMPORARY_ACCOUNT_LOCK":
            tool = (
                "CyberShield Privilege Response Bridge"
            )

            command_display = (
                f"usermod -L {target}"
            )

            verification_command = (
                f"passwd -S {target}"
            )

        # -----------------------------------------------------
        # Movimiento lateral SSH
        # -----------------------------------------------------
        elif (
            action_type
            == "RESTRICT_LATERAL_COMMUNICATION"
        ):
            tool = (
                "CyberShield Lateral Response Bridge / iptables"
            )

            command_display = (
                "iptables -I INPUT 1 "
                f"-s {target} "
                "-p tcp --dport 22 -j DROP"
            )

            verification_command = (
                "iptables -C INPUT "
                f"-s {target} "
                "-p tcp --dport 22 -j DROP"
            )

            rollback_command = (
                "iptables -D INPUT "
                f"-s {target} "
                "-p tcp --dport 22 -j DROP"
            )

        # -----------------------------------------------------
        # Exfiltración de datos
        # -----------------------------------------------------
        elif action_type == "RESTRICT_DATA_FLOW":
            tool = (
                "CyberShield Exfil Response Bridge / iptables"
            )

            command_display = (
                "iptables -I OUTPUT 1 "
                f"-d {target} "
                "-p tcp --dport 8765 -j REJECT"
            )

            verification_command = (
                "iptables -C OUTPUT "
                f"-d {target} "
                "-p tcp --dport 8765 -j REJECT"
            )

            rollback_command = (
                "iptables -D OUTPUT "
                f"-d {target} "
                "-p tcp --dport 8765 -j REJECT"
            )

        # -----------------------------------------------------
        # SC2 - Dispositivo no autorizado
        # La restricción ocurre en Device Trust.
        # No se inventa un comando de sistema operativo.
        # -----------------------------------------------------
        elif action_type == "RESTRICT_DEVICE_ACCESS":
            tool = (
                "CyberShield Device Trust / "
                "SC2-SC3-SC5 Response Bridge"
            )

            command_display = (
                "Device Trust: DENY ACCESS "
                f"device_uuid={target}"
            )

            verification_command = (
                "CyberShield: verificar dispositivo "
                "como no registrado/no confiable"
            )

        # -----------------------------------------------------
        # SC3 - Cambio no autorizado de archivo crítico
        # -----------------------------------------------------
        elif action_type == "PROTECT_CRITICAL_FILE":
            if (response_action.result or "").startswith("[SC3_LAB_FILESYSTEM]"):
                tool = "CyberShield SC3 Lab / Python os.chmod"
                command_display = f"Python: os.chmod({target!r}, 0o444)"
                verification_command = (
                    f"Python: stat.S_IMODE({target!r}) == 0o444 "
                    "y SHA-256 coincidente"
                )
                rollback_command = f"Python: os.chmod({target!r}, 0o600)"
            else:
                tool = (
                    "CyberShield SC2-SC3-SC5 Response Bridge / "
                    "Filesystem permissions"
                )
                command_display = f"chmod 0444 {target}"
                verification_command = f"stat {target}"
                rollback_command = f"chmod 0644 {target}"

        # -----------------------------------------------------
        # SC5 - Conexión saliente sospechosa
        # -----------------------------------------------------
        elif action_type == "RESTRICT_OUTBOUND_CONNECTION":
            tool = (
                "CyberShield SC2-SC3-SC5 Response Bridge / "
                "iptables"
            )

            if ":" in target:
                destination_ip, destination_port = (
                    target.rsplit(":", 1)
                )
            else:
                destination_ip = target
                destination_port = "8088"

            command_display = (
                "iptables -I OUTPUT 1 "
                f"-d {destination_ip} "
                "-p tcp "
                f"--dport {destination_port} "
                "-j REJECT"
            )

            verification_command = (
                "iptables -C OUTPUT "
                f"-d {destination_ip} "
                "-p tcp "
                f"--dport {destination_port} "
                "-j REJECT"
            )

            rollback_command = (
                "iptables -D OUTPUT "
                f"-d {destination_ip} "
                "-p tcp "
                f"--dport {destination_port} "
                "-j REJECT"
            )

        # -----------------------------------------------------
        # Ransomware-like de laboratorio
        # No se inventa un comando shell:
        # la defensa real se ejecuta desde Python.
        # -----------------------------------------------------
        elif action_type == "CONTAIN_HOST":
            tool = (
                "CyberShield Lab Response Bridge / Python"
            )

            command_display = (
                "Python: os.kill("
                "PID verificado de ransomware_demo.py, "
                "signal.SIGTERM)"
            )

            verification_command = (
                "Python: verify_containment() "
                "y Path.chmod(mode & ~0o222) "
                "sobre ransomware-demo"
            )

        # -----------------------------------------------------
        # Construcción de terminal de evidencia
        # -----------------------------------------------------
        terminal_lines = []

        if command_display:
            terminal_lines.append({
                "kind": "command",
                "level": "INFO",
                "text": command_display,
            })

        if verification_command:
            terminal_lines.append({
                "kind": "command",
                "level": "INFO",
                "text": verification_command,
            })

        result_text = (
            response_action.result or ""
        )

        for result_line in result_text.splitlines():
            clean_line = result_line.strip()

            if not clean_line:
                continue

            is_rollback = (
                clean_line.startswith(
                    "ROLLBACK:"
                )
            )

            if (
                is_rollback
                and rollback_command
            ):
                terminal_lines.append({
                    "kind": "command",
                    "level": "INFO",
                    "text": rollback_command,
                })

            terminal_lines.append({
                "kind": "output",
                "level": (
                    "INFO"
                    if is_rollback
                    else (
                        "ERROR"
                        if response_action.status
                        == "failed"
                        else "OK"
                    )
                ),
                "text": clean_line,
            })

        response_payload = {
            "id": response_action.id,
            "action_type": action_type,
            "target": response_action.target,
            "status": response_action.status,
            "reversible": (
                response_action.reversible
            ),
            "duration_seconds": (
                response_action.duration_seconds
            ),
            "tool": tool,
            "command_display": (
                command_display
            ),
            "verification_command": (
                verification_command
            ),
            "rollback_command": (
                rollback_command
            ),
            "terminal_lines": (
                terminal_lines
            ),
            "reason": response_action.reason,
            "result": response_action.result,
            "created_at": (
                response_action.created_at
            ),
            "executed_at": (
                response_action.executed_at
            ),
            "rolled_back_at": (
                response_action.rolled_back_at
            ),
            "failure_reason": (
                response_action.result
                if response_action.status
                == "failed"
                else None
            ),
        }

    # =========================================================
    # RESPUESTA FINAL
    # =========================================================

    return {
        "incident_id": incident.id,
        "event_id": event.id,

        "status": evidence_status,
        "incident_status": incident.status,

        "severity": incident.severity,

        "event_type": event.event_type,
        "source": event.source,

        "source_ip": (
            str(event.source_ip)
            if event.source_ip
            else None
        ),

        "server_id": event.server_id,

        "description": event.description,

        "detection": {
            "rule_id": details.get(
                "wazuh_rule_id"
            ),
            "wazuh_level": details.get(
                "wazuh_level"
            ),
            "attempts": details.get(
                "attempts"
            ),
            "user": details.get(
                "destination_user",
                details.get("user"),
            ),
            "sensor_confirmed": any(
                bool(details.get(flag, False))
                for flag in (
                    "sensor_confirmed_bruteforce",
                    "sensor_confirmed_ransomware_like",
                    "sensor_confirmed_privilege",
                    "sensor_confirmed_lateral",
                    "sensor_confirmed_exfiltration",
                )
            ),
            "timestamp": (
                details.get(
                    "original_timestamp"
                )
                or event.created_at
            ),
        },

        "mitre": {
            "technique_id": (
                mitre.technique_id
            ),
            "technique_name": (
                mitre.technique_name
            ),
            "tactic": mitre.tactic,
            "reference_url": (
                mitre.reference_url
            ),
        }
        if mitre
        else None,

        "response": response_payload,

        "timeline": timeline,
    }

@router.get("/{incident_id}/analysis")
def get_incident_analysis(
    incident_id: int,
    db: Session = Depends(get_db),
    _reviewer = Depends(require_roles("admin", "engineer")),
    use_ai: bool = False,
):
    """Análisis explicable de un incidente existente; exclusivamente SELECT."""
    from app.services.intelligence.incident_analysis import analyze_incident

    if incident_id < 1:
        raise HTTPException(status_code=422, detail="ID de incidente inválido")
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incidente no encontrado")
    event = db.query(Event).filter(Event.id == incident.event_id).first()
    if event is None:
        raise HTTPException(status_code=404, detail="Evento asociado no encontrado")
    mitre = (
        db.query(IncidentMitre)
        .filter(IncidentMitre.incident_id == incident_id)
        .order_by(IncidentMitre.is_primary.desc(), IncidentMitre.id.asc())
        .first()
    )
    response = (
        db.query(ResponseAction)
        .filter(ResponseAction.incident_id == incident_id)
        .order_by(ResponseAction.id.desc())
        .first()
    )
    incident_record = {"id": incident.id, "severity": incident.severity, "status": incident.status}
    event_record = {
        "event_type": event.event_type, "source": event.source,
        "scope": event.scope, "details": event.details,
    }
    mitre_record = ({
        "technique_id": mitre.technique_id,
        "technique_name": mitre.technique_name,
        "tactic": mitre.tactic,
    } if mitre else None)
    response_record = ({"status": response.status} if response else None)
    from app.services.intelligence.incident_ai import generate_incident_explanation
    analysis = analyze_incident(incident_record, event_record, mitre_record, response_record)
    analysis.update(generate_incident_explanation(analysis, enabled=use_ai))
    return analysis
