"""VPS 管理接口。

全部注册在管理分组下（``require_admin`` + 维护模式检查）。接口只返回脱敏状态：
SSH 密码、私钥、面板密码、Cloudflare Token 均不可读回。
"""

from __future__ import annotations

import asyncio
import functools
import logging
import queue

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.vps import VpsOperation, VpsPanel, VpsServer
from app.schemas.common import Page, build_page_meta
from app.schemas.vps import (
    GeneratedInboundRead,
    InboundCreate,
    InboundDeleteRequest,
    InboundGenerateRequest,
    InboundImportRead,
    InboundRead,
    InboundUpdate,
    InstallRequest,
    OperationAccepted,
    NodeGeneratorOptionsRead,
    PanelNodeCleanupRead,
    PanelNodeSyncRead,
    PanelAdoptRequest,
    PanelLoginRead,
    PreflightRead,
    VpsCertificateRead,
    VpsCheckRead,
    VpsCommandRead,
    VpsCommandRequest,
    VpsFileListRead,
    VpsOperationRead,
    VpsPanelRead,
    VpsPanelUpdate,
    VpsServerCreate,
    VpsServerRead,
    VpsServerUpdate,
    VpsSummary,
    VpsUploadRead,
)
from app.services.errors import ConflictError, NotFoundError, ValidationError
from app.services.vps import installer, service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/vps", tags=["VPS 管理"])


def _operation_read(operation: VpsOperation) -> VpsOperationRead:
    return VpsOperationRead(
        id=operation.id,
        server_id=operation.server_id,
        panel_id=operation.panel_id,
        action=operation.action,
        status=operation.status,
        params=operation.params or {},
        steps=operation.steps or [],
        result=operation.result or {},
        error=operation.error,
        started_at=operation.started_at,
        finished_at=operation.finished_at,
        duration_ms=operation.duration_ms,
        created_at=operation.created_at,
    )


@router.get("/summary", response_model=VpsSummary, summary="VPS 概览")
def read_summary(db: Session = Depends(get_db)) -> VpsSummary:
    return VpsSummary(**service.summary(db))


@router.get("/servers", response_model=Page[VpsServerRead], summary="服务器列表")
def read_servers(
    page: int = Query(1, ge=1),
    page_size: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Page[VpsServerRead]:
    size = page_size or settings.default_page_size
    if size > settings.max_page_size:
        raise ValidationError(f"每页条数不能超过 {settings.max_page_size}")
    total = int(db.scalar(select(func.count(VpsServer.id))) or 0)
    rows = db.scalars(
        select(VpsServer).order_by(VpsServer.id).offset((page - 1) * size).limit(size)
    ).all()
    items = [service.server_read(row, service.panel_count(db, row.id)) for row in rows]
    return Page(items=items, meta=build_page_meta(page=page, page_size=size, total=total))


@router.post(
    "/servers",
    response_model=VpsServerRead,
    status_code=status.HTTP_201_CREATED,
    summary="登记服务器",
)
def create_server(payload: VpsServerCreate, db: Session = Depends(get_db)) -> VpsServerRead:
    server = service.create_server(db, payload)
    return service.server_read(server, 0)


@router.get("/servers/{server_id}", response_model=VpsServerRead, summary="服务器详情")
def read_server(server_id: int, db: Session = Depends(get_db)) -> VpsServerRead:
    server = service.get_server(db, server_id)
    return service.server_read(server, service.panel_count(db, server.id))


@router.patch("/servers/{server_id}", response_model=VpsServerRead, summary="修改服务器")
def update_server(
    server_id: int, payload: VpsServerUpdate, db: Session = Depends(get_db)
) -> VpsServerRead:
    server = service.get_server(db, server_id)
    server = service.update_server(db, server, payload)
    return service.server_read(server, service.panel_count(db, server.id))


@router.delete(
    "/servers/{server_id}", status_code=status.HTTP_204_NO_CONTENT, summary="删除服务器"
)
def delete_server(server_id: int, db: Session = Depends(get_db)) -> Response:
    server = service.get_server(db, server_id)
    service.delete_server(db, server)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/servers/{server_id}/check", response_model=VpsCheckRead, summary="SSH 探活")
def check_server(server_id: int, db: Session = Depends(get_db)) -> VpsCheckRead:
    server = service.get_server(db, server_id)
    return service.check_server(db, server)


@router.post(
    "/servers/{server_id}/exec",
    response_model=VpsCommandRead,
    summary="执行 SSH 命令",
)
def exec_command(
    server_id: int,
    payload: VpsCommandRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> VpsCommandRead:
    server = service.get_server(db, server_id)
    result = service.run_console_command(db, server, payload)
    # 命令输出可能包含服务器凭据或配置，禁止缓存。
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get(
    "/servers/{server_id}/files",
    response_model=VpsFileListRead,
    summary="列出远程目录",
)
def list_server_files(
    server_id: int,
    response: Response,
    path: str = Query(default="", max_length=4096),
    show_hidden: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> VpsFileListRead:
    server = service.get_server(db, server_id)
    result = service.list_remote_files(db, server, path, show_hidden=show_hidden)
    # 目录列表可能暴露服务器目录结构，禁止缓存。
    response.headers["Cache-Control"] = "no-store"
    return result


@router.put(
    "/servers/{server_id}/upload",
    response_model=VpsUploadRead,
    summary="流式上传文件到服务器",
)
async def upload_server_file(
    server_id: int,
    request: Request,
    response: Response,
    remote_path: str = Query(..., min_length=1, max_length=4096),
    filename: str | None = Query(default=None, max_length=255),
    mode: str = Query(default="0644", pattern=r"^0?[0-7]{3}$"),
    overwrite: bool = Query(default=True),
    create_parents: bool = Query(default=True),
    backup_existing: bool = Query(default=False),
    verify: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> VpsUploadRead:
    """请求体就是文件二进制；不设置应用层大小限制。

    后端按块转发到 SFTP，整个链路只保留少量队列数据，不会把文件读进内存，
    也不会在 ProxyHub 本地落临时文件。Nginx 需要关闭请求体缓冲。
    """

    server = service.get_server(db, server_id)
    resolved_path = service.resolve_upload_path(remote_path, filename)
    parsed_mode = service.parse_upload_mode(mode)
    operation = service.begin_upload_operation(
        db,
        server,
        remote_path=resolved_path,
        mode=parsed_mode,
        overwrite=overwrite,
        create_parents=create_parents,
        backup_existing=backup_existing,
        verify=verify,
    )

    chunks: queue.Queue[object] = queue.Queue(maxsize=4)
    loop = asyncio.get_running_loop()
    task = loop.run_in_executor(
        None,
        functools.partial(
            service.upload_server_stream,
            server_id,
            operation.id,
            chunks,
            remote_path=resolved_path,
            mode=parsed_mode,
            overwrite=overwrite,
            create_parents=create_parents,
            backup_existing=backup_existing,
            verify=verify,
        ),
    )

    async def put_chunk(item: object) -> None:
        while True:
            try:
                chunks.put_nowait(item)
                return
            except queue.Full:
                if task.done():
                    await task
                    raise RuntimeError("上传任务提前结束")
                await asyncio.sleep(0.01)

    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            await put_chunk(chunk)
        await put_chunk(service.UPLOAD_END)
        result = await task
        response.headers["Cache-Control"] = "no-store"
        return result
    except BaseException:
        try:
            await put_chunk(service.UPLOAD_ABORT)
        except BaseException:  # noqa: BLE001 - 工作线程可能已经退出
            pass
        # 等待工作线程清理远端临时文件；不要覆盖原始异常。
        try:
            await task
        except BaseException:  # noqa: BLE001
            pass
        raise


@router.post(
    "/servers/{server_id}/preflight", response_model=PreflightRead, summary="安装前预检"
)
def preflight(
    server_id: int,
    domain: str | None = Query(None, max_length=255),
    panel_port: int = Query(2053, ge=1, le=65535),
    panel_kind: str = Query("3x-ui", pattern="^(3x-ui|s-ui)$"),
    db: Session = Depends(get_db),
) -> PreflightRead:
    server = service.get_server(db, server_id)
    normalized = (domain or "").strip().lower().rstrip(".") or None
    return service.preflight(
        db,
        server,
        domain=normalized,
        panel_port=panel_port,
        panel_kind=panel_kind,
    )


@router.post(
    "/servers/{server_id}/install",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="自动安装 3x-ui / S-UI",
)
def install_panel(
    server_id: int, payload: InstallRequest, db: Session = Depends(get_db)
) -> OperationAccepted:
    server = service.get_server(db, server_id)
    operation = installer.start_install(db, server, payload)
    return OperationAccepted(operation_id=operation.id, status=operation.status)


@router.get(
    "/servers/{server_id}/panels", response_model=list[VpsPanelRead], summary="服务器面板列表"
)
def read_server_panels(server_id: int, db: Session = Depends(get_db)) -> list[VpsPanelRead]:
    service.get_server(db, server_id)
    return [service.panel_read(panel) for panel in service.list_panels(db, server_id)]


@router.post(
    "/servers/{server_id}/panels/adopt",
    response_model=VpsPanelRead,
    status_code=status.HTTP_201_CREATED,
    summary="接管已有面板",
)
def adopt_panel(
    server_id: int, payload: PanelAdoptRequest, db: Session = Depends(get_db)
) -> VpsPanelRead:
    server = service.get_server(db, server_id)
    panel = service.adopt_panel(db, server, payload)
    return service.panel_read(panel)


@router.get("/panels/{panel_id}", response_model=VpsPanelRead, summary="面板详情")
def read_panel(panel_id: int, db: Session = Depends(get_db)) -> VpsPanelRead:
    return service.panel_read(service.get_panel(db, panel_id))


@router.patch("/panels/{panel_id}", response_model=VpsPanelRead, summary="修改面板入口")
def update_panel(
    panel_id: int, payload: VpsPanelUpdate, db: Session = Depends(get_db)
) -> VpsPanelRead:
    panel = service.get_panel(db, panel_id)
    return service.panel_read(service.update_panel(db, panel, payload))


@router.delete(
    "/panels/{panel_id}", status_code=status.HTTP_204_NO_CONTENT, summary="删除面板登记"
)
def delete_panel(panel_id: int, db: Session = Depends(get_db)) -> Response:
    panel = service.get_panel(db, panel_id)
    service.delete_panel(db, panel)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/panels/{panel_id}/login-test", response_model=PanelLoginRead, summary="面板登录测试"
)
def login_test(panel_id: int, db: Session = Depends(get_db)) -> PanelLoginRead:
    panel = service.get_panel(db, panel_id)
    try:
        return service.panel_login_test(panel)
    finally:
        db.commit()


@router.post(
    "/panels/{panel_id}/certificates/scan",
    response_model=VpsCertificateRead,
    summary="扫描并登记面板现有证书",
)
def scan_panel_certificate(
    panel_id: int, db: Session = Depends(get_db)
) -> VpsCertificateRead:
    panel = service.get_panel(db, panel_id)
    return service.certificate_read(service.scan_panel_certificate(db, panel))


@router.get(
    "/panels/{panel_id}/inbounds", response_model=list[InboundRead], summary="入站列表"
)
def read_inbounds(panel_id: int, db: Session = Depends(get_db)) -> list[InboundRead]:
    panel = service.get_panel(db, panel_id)
    return [InboundRead(**item) for item in service.list_inbounds(panel)]


@router.get(
    "/panels/{panel_id}/node-generator",
    response_model=NodeGeneratorOptionsRead,
    summary="一键生成节点能力与模板",
)
def read_node_generator_options(
    panel_id: int, db: Session = Depends(get_db)
) -> NodeGeneratorOptionsRead:
    panel = service.get_panel(db, panel_id)
    return NodeGeneratorOptionsRead(**service.node_generator_options(db, panel))


@router.post(
    "/panels/{panel_id}/node-generator",
    response_model=GeneratedInboundRead,
    status_code=status.HTTP_201_CREATED,
    summary="一键生成节点",
)
def generate_node(
    panel_id: int,
    payload: InboundGenerateRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> GeneratedInboundRead:
    panel = service.get_panel(db, panel_id)
    result = service.generate_inbound_node(db, panel, payload)
    # 分享链接包含客户端凭据，禁止浏览器或代理缓存。
    response.headers["Cache-Control"] = "no-store"
    return GeneratedInboundRead(**result)


@router.post(
    "/panels/{panel_id}/inbounds",
    status_code=status.HTTP_201_CREATED,
    summary="新增入站",
)
def create_inbound(
    panel_id: int, payload: InboundCreate, db: Session = Depends(get_db)
) -> dict:
    panel = service.get_panel(db, panel_id)
    return service.create_inbound(db, panel, payload)


@router.patch("/panels/{panel_id}/inbounds/{inbound_id}", summary="修改入站")
def update_inbound(
    panel_id: int,
    inbound_id: int,
    payload: InboundUpdate,
    db: Session = Depends(get_db),
) -> dict:
    panel = service.get_panel(db, panel_id)
    return service.update_inbound(db, panel, inbound_id, payload)


@router.post(
    "/panels/{panel_id}/inbounds/{inbound_id}/delete", summary="删除入站（二次确认）"
)
def delete_inbound(
    panel_id: int,
    inbound_id: int,
    payload: InboundDeleteRequest,
    db: Session = Depends(get_db),
) -> dict:
    panel = service.get_panel(db, panel_id)
    return service.delete_inbound(db, panel, inbound_id, payload.confirm_remark)


@router.post("/panels/{panel_id}/inbounds/{inbound_id}/toggle", summary="启用/停用入站")
def toggle_inbound(
    panel_id: int,
    inbound_id: int,
    enable: bool = Query(..., description="true 启用，false 停用"),
    db: Session = Depends(get_db),
) -> dict:
    panel = service.get_panel(db, panel_id)
    return service.toggle_inbound(db, panel, inbound_id, enable)


@router.post(
    "/panels/{panel_id}/inbounds/{inbound_id}/import-nodes",
    response_model=InboundImportRead,
    summary="把入站客户端导入节点管理",
)
def import_inbound_nodes(
    panel_id: int,
    inbound_id: int,
    db: Session = Depends(get_db),
) -> InboundImportRead:
    panel = service.get_panel(db, panel_id)
    return InboundImportRead(**service.import_inbound_nodes(db, panel, inbound_id))


@router.post(
    "/panels/{panel_id}/nodes/sync",
    response_model=PanelNodeSyncRead,
    summary="重新同步面板节点",
)
def sync_panel_nodes(panel_id: int, db: Session = Depends(get_db)) -> PanelNodeSyncRead:
    panel = service.get_panel(db, panel_id)
    return PanelNodeSyncRead(**service.sync_panel_nodes(db, panel))


@router.post(
    "/panels/{panel_id}/nodes/cleanup",
    response_model=PanelNodeCleanupRead,
    summary="清理面板失联节点",
)
def cleanup_panel_nodes(panel_id: int, db: Session = Depends(get_db)) -> PanelNodeCleanupRead:
    panel = service.get_panel(db, panel_id)
    return PanelNodeCleanupRead(**service.cleanup_panel_nodes(db, panel))


@router.get("/operations/{operation_id}", response_model=VpsOperationRead, summary="操作详情")
def read_operation(operation_id: int, db: Session = Depends(get_db)) -> VpsOperationRead:
    operation = db.get(VpsOperation, operation_id)
    if operation is None:
        raise NotFoundError("操作记录不存在")
    return _operation_read(operation)


@router.get(
    "/servers/{server_id}/operations",
    response_model=list[VpsOperationRead],
    summary="服务器操作记录",
)
def read_server_operations(
    server_id: int,
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> list[VpsOperationRead]:
    service.get_server(db, server_id)
    rows = db.scalars(
        select(VpsOperation)
        .where(VpsOperation.server_id == server_id)
        .order_by(VpsOperation.id.desc())
        .limit(limit)
    ).all()
    return [_operation_read(row) for row in rows]


@router.get("/certificates", response_model=list[VpsCertificateRead], summary="证书列表")
def read_certificates(
    server_id: int | None = Query(None), db: Session = Depends(get_db)
) -> list[VpsCertificateRead]:
    return [service.certificate_read(item) for item in service.list_certificates(db, server_id)]


@router.post(
    "/certificates/{certificate_id}/renew",
    response_model=OperationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    summary="手动续期证书",
)
def renew_certificate(
    certificate_id: int, db: Session = Depends(get_db)
) -> OperationAccepted:
    certificate = service.get_certificate(db, certificate_id)
    if not certificate.auto_renew or certificate.provider == "external":
        raise ConflictError("该证书由外部工具维护，ProxyHub 不会代为续期")
    operation = installer.start_renew(db, certificate)
    return OperationAccepted(operation_id=operation.id, status=operation.status)
