"""Bounded local OCR of existing public Telegram picture previews."""
from __future__ import annotations

from contextlib import redirect_stdout
import http.client
import importlib.util
from io import BytesIO
import ipaddress
import json
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
from threading import Event, RLock, Thread
import time
from urllib.parse import urljoin
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
import warnings

from darkweb_collector.storage_paths import data_root
from darkweb_collector.telegram_collector import CollectionError, file_lock
from darkweb_collector.telegram_thumbnails import THUMBNAIL_MAX_BYTES, THUMBNAIL_PREFIX, inline_thumbnail_bytes


logger = logging.getLogger(__name__)
MAX_IMAGES = 20
MAX_CHILD_INPUT = 1024 + MAX_IMAGES * (len(THUMBNAIL_PREFIX) + 4 * ((THUMBNAIL_MAX_BYTES + 2) // 3) + 4)
MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_PIXELS = 16_000_000
MAX_TEXT_CHARACTERS = 20000
JOB_TIMEOUT_SECONDS = 120
IMAGE_TIMEOUT_SECONDS = 20
MODEL_FILES = {
    "Det": "PP-OCRv6_det_small.onnx",
    "Cls": "ch_ppocr_mobile_v2.0_cls_mobile.onnx",
    "Rec": "PP-OCRv6_rec_small.onnx",
}
_worker: Thread | None = None
_lock = RLock()
_stop, _wake = Event(), Event()
_current_message_id = ""
_engine_verified = False
_runtime_error = ""


class OcrUnavailable(RuntimeError):
    pass


def _store():
    from darkweb_collector import telegram_monitoring

    return telegram_monitoring


def _model_paths() -> dict[str, Path]:
    spec = importlib.util.find_spec("rapidocr")
    if spec is None or not spec.submodule_search_locations:
        return {}
    directory = Path(next(iter(spec.submodule_search_locations))) / "models"
    return {stage: directory / name for stage, name in MODEL_FILES.items()}


def status() -> dict:
    try:
        dependencies = all(importlib.util.find_spec(name) is not None for name in ("rapidocr", "onnxruntime", "PIL", "cv2", "numpy"))
        models = _model_paths() if dependencies else {}
        cached = bool(models) and all(path.is_file() and path.stat().st_size > 100000 for path in models.values())
    except (ImportError, OSError, ValueError):
        dependencies, cached = False, False
    reason = _runtime_error or ("" if dependencies and cached else "未安装本地 OCR 可选依赖" if not dependencies else "本地 OCR 模型缺失，请重新安装 OCR 可选依赖")
    with _lock:
        running = bool(_worker and _worker.is_alive())
        return {"available": bool(dependencies and cached and not _runtime_error), "reason": reason,
                "dependencies_available": dependencies, "models_cached": cached, "engine_verified": _engine_verified,
                "worker_running": running, "stopping": running and _stop.is_set(),
                "current_message_id": _current_message_id, "max_images": MAX_IMAGES,
                "max_image_bytes": MAX_IMAGE_BYTES, "max_pixels": MAX_PIXELS,
                "job_timeout_seconds": JOB_TIMEOUT_SECONDS, "engine": "RapidOCR CPU", "local_processing": True}


def _remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise OcrUnavailable("图片 OCR 超时，请稍后重试")
    return value


def _safe_url(value: str) -> str:
    result = _store().safe_thumbnail_url(value)
    if not result:
        raise OcrUnavailable("图片预览地址不在允许的 Telegram CDN 范围内")
    return result


def _public_address(host: str) -> str:
    addresses = [entry[4][0] for entry in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)]
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise OcrUnavailable("图片 CDN 未解析到允许的公网地址")
    return addresses[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        # Trust an administrator-configured proxy, but pin its CONNECT destination to a public CDN IP.
        target = self._tunnel_host or self.host
        address = _public_address(target)
        if self._tunnel_host:
            self.sock = self._create_connection((self.host, self.port), self.timeout, self.source_address)
            self._tunnel_host = address
            try:
                self._tunnel()
            finally:
                self._tunnel_host = target
        else:
            self.sock = self._create_connection((address, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=target)


class _SafeHTTPS(HTTPSHandler):
    def https_open(self, request):
        return self.do_open(_PinnedHTTPSConnection, request, context=self._context)


class _SafeRedirect(HTTPRedirectHandler):
    max_redirections = 3
    max_repeats = 1

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        _safe_url(urljoin(request.full_url, newurl))
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def download_image(url: str, deadline: float) -> bytes:
    deadline = min(deadline, time.monotonic() + IMAGE_TIMEOUT_SECONDS)
    request = Request(_safe_url(url), headers={"User-Agent": "DWTI-TelegramOCR/1.0", "Accept": "image/*", "Accept-Encoding": "identity"})
    try:
        with build_opener(_SafeRedirect(), _SafeHTTPS()).open(request, timeout=min(8, _remaining(deadline))) as response:
            _safe_url(response.geturl())
            if response.headers.get_content_type() not in {"image/jpeg", "image/png", "image/webp", "image/gif"}:
                raise OcrUnavailable("图片预览未返回支持的图片类型")
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > MAX_IMAGE_BYTES:
                raise OcrUnavailable("图片超过 8 MiB 识别限制")
            content = bytearray()
            while True:
                _remaining(deadline)
                chunk = response.read1(min(65536, MAX_IMAGE_BYTES + 1 - len(content)))
                if not chunk:
                    break
                content.extend(chunk)
                if len(content) > MAX_IMAGE_BYTES:
                    raise OcrUnavailable("图片超过 8 MiB 识别限制")
            return bytes(content)
    except OcrUnavailable:
        raise
    except Exception:
        raise OcrUnavailable("无法读取 Telegram 图片预览，请稍后重试") from None


def decode_image(content: bytes):
    from PIL import Image, ImageOps

    if not content or len(content) > MAX_IMAGE_BYTES:
        raise OcrUnavailable("图片为空或超过 8 MiB 识别限制")
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(content)) as image:
                if image.format not in {"JPEG", "PNG", "WEBP", "GIF"} or image.width * image.height > MAX_PIXELS:
                    raise OcrUnavailable("图片格式或像素超过识别限制")
                image.seek(0)
                return ImageOps.exif_transpose(image).convert("RGB")
    except OcrUnavailable:
        raise
    except Exception:
        raise OcrUnavailable("图片无法安全解码或像素超过识别限制") from None


def create_engine():
    paths = _model_paths()
    if not paths or any(not path.is_file() for path in paths.values()):
        raise OcrUnavailable("本地 OCR 模型缺失，请重新安装 OCR 可选依赖")
    import cv2
    from rapidocr import RapidOCR
    from rapidocr.utils.download_file import DownloadFile

    def no_download(*args, **kwargs):
        raise OcrUnavailable("OCR 模型或字典缺失，任务不会自动下载模型")

    DownloadFile.run = staticmethod(no_download)
    cv2.setNumThreads(1)
    parameters = {f"{stage}.model_path": str(path) for stage, path in paths.items()}
    parameters.update({"Global.log_level": "critical", "Global.max_side_len": 2000,
                       "EngineConfig.onnxruntime.intra_op_num_threads": 1,
                       "EngineConfig.onnxruntime.inter_op_num_threads": 1,
                       "EngineConfig.onnxruntime.use_cuda": False})
    engine = RapidOCR(params=parameters)
    # RapidOCR 3.10 lazily loads stages. Validate all bundled models before claiming work.
    engine._load_det_model()
    engine._load_cls_model()
    engine._load_rec_model()
    return engine


def recognize_image(engine, content: bytes) -> str:
    image = decode_image(content)
    try:
        result = engine(image)
        text = "\n".join(str(line).strip() for line in (getattr(result, "txts", None) or ()) if str(line).strip())
        if len(text) > MAX_TEXT_CHARACTERS:
            raise OcrUnavailable("图片识别文本超过长度限制")
        return text
    finally:
        image.close()


def _child_job(payload: dict) -> dict:
    try:
        engine = create_engine()
    except Exception:
        return {"ok": False, "kind": "engine", "error": "本地 OCR 引擎或模型无法加载，请检查可选依赖", "images_processed": 0}
    if payload.get("check"):
        return {"ok": True, "images_processed": 0}
    processed, texts = 0, []
    try:
        urls = payload.get("preview_urls")
        if not isinstance(urls, list) or not 1 <= len(urls) <= MAX_IMAGES:
            raise OcrUnavailable("图片数量不在单次 OCR 支持范围内")
        deadline = time.monotonic() + JOB_TIMEOUT_SECONDS - 5
        for index, url in enumerate(urls, 1):
            content = inline_thumbnail_bytes(url) or download_image(url, deadline)
            _remaining(deadline)
            text = recognize_image(engine, content)
            processed += 1
            if text:
                texts.append((f"[图片 {index}]\n" if len(urls) > 1 else "") + text)
            if sum(map(len, texts)) > MAX_TEXT_CHARACTERS:
                raise OcrUnavailable("图片识别文本超过长度限制")
        _remaining(deadline)
        return {"ok": True, "text": "\n\n".join(texts), "images_processed": processed}
    except OcrUnavailable as exc:
        return {"ok": False, "kind": "image", "error": str(exc), "images_processed": processed}
    except Exception:
        return {"ok": False, "kind": "image", "error": "图片 OCR 未完成，请稍后重试", "images_processed": processed}


def _terminate(process) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def _run_child(payload: dict, stop_event: Event | None = None) -> dict:
    data = json.dumps(payload, ensure_ascii=True)
    if len(data) > MAX_CHILD_INPUT:
        raise OcrUnavailable("图片 OCR 输入超出单次大小限制")
    environment = dict(os.environ)
    environment.update({key: "1" for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")})
    environment["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(str(path) for path in sys.path if path))
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 0
    process = subprocess.Popen([sys.executable, "-m", "darkweb_collector.telegram_ocr", "--child"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               text=True, encoding="utf-8", env=environment, creationflags=flags)
    deadline = time.monotonic() + JOB_TIMEOUT_SECONDS
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                raise OcrUnavailable("OCR 监测已停止，可稍后手动重试")
            remaining = _remaining(deadline)
            try:
                output, _ = process.communicate(input=data, timeout=min(0.25, remaining))
                break
            except subprocess.TimeoutExpired:
                data = None
        if process.returncode or len(output) > 256 * 1024:
            raise OcrUnavailable("本地 OCR 子进程未正常完成")
        result = json.loads(output)
        if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
            raise OcrUnavailable("本地 OCR 返回了无效结果")
        return result
    except OcrUnavailable:
        raise
    except Exception:
        raise OcrUnavailable("本地 OCR 子进程未正常完成") from None
    finally:
        _terminate(process)
        for pipe in (process.stdin, process.stdout):
            if pipe:
                pipe.close()


def _execute_job(job: dict) -> None:
    global _current_message_id, _runtime_error
    if not _store().claim_ocr(job["id"], job["input_version"]):
        return
    with _lock:
        _current_message_id = job["id"]
    try:
        result = _run_child({"preview_urls": job["preview_urls"]}, _stop)
        if not result["ok"]:
            if result.get("kind") == "engine":
                _runtime_error = "本地 OCR 引擎或模型无法加载，请修复依赖后重启监测服务"
            _store().save_ocr_result(job["id"], job["input_version"], text="", status="failed",
                                     error=result.get("error") or "图片 OCR 未完成", images_processed=result.get("images_processed", 0))
        else:
            text = str(result.get("text") or "")
            _store().save_ocr_result(job["id"], job["input_version"], text=text,
                                     status="done" if text.strip() else "no_text", images_processed=result.get("images_processed", 0))
    except OcrUnavailable as exc:
        _store().save_ocr_result(job["id"], job["input_version"], text="", status="failed", error=str(exc))
    except Exception as exc:
        logger.warning("Telegram OCR job failed (%s)", type(exc).__name__)
        try:
            _store().save_ocr_result(job["id"], job["input_version"], text="", status="failed", error="OCR 持久化未完成，请稍后重试")
        except Exception:
            pass
    finally:
        with _lock:
            _current_message_id = ""


def _worker_loop() -> None:
    global _engine_verified, _runtime_error
    while not _stop.is_set():
        _wake.clear()
        if status()["available"]:
            try:
                with file_lock(data_root() / "run" / "telegram-ocr.lock"):
                    if not _engine_verified:
                        check = _run_child({"check": True}, _stop)
                        if not check["ok"]:
                            _runtime_error = "本地 OCR 引擎或模型校验失败，请修复依赖后重启监测服务"
                        else:
                            _engine_verified = True
                    if _engine_verified and not _stop.is_set():
                        jobs = _store().list_pending_ocr(limit=1)
                        if jobs:
                            _execute_job(jobs[0])
                            _wake.set()
            except CollectionError:
                pass  # Another API worker owns the single local OCR process.
            except OcrUnavailable:
                if not _stop.is_set():
                    _runtime_error = "本地 OCR 引擎校验超时或失败，请检查依赖后重启监测服务"
            except Exception as exc:
                logger.warning("Telegram OCR scheduler tick skipped (%s)", type(exc).__name__)
        if _wake.is_set():
            _stop.wait(1)
        else:
            _wake.wait(15)


def start_monitor() -> dict:
    global _worker
    with _lock:
        if not _worker or not _worker.is_alive():
            _stop.clear()
            _worker = Thread(target=_worker_loop, name="telegram-local-ocr", daemon=True)
            _worker.start()
        _wake.set()
    return status()


def stop_monitor(wait_seconds: float = 5) -> dict:
    with _lock:
        _stop.set()
        _wake.set()
        worker = _worker
    if worker and worker.is_alive():
        worker.join(timeout=max(0, min(wait_seconds, 10)))
    return status()


def request(message_id: str) -> dict:
    job = _store().get_ocr_job(message_id)
    if job is None:
        raise _store().NotFoundError("消息不存在")
    if not job.get("preview_urls"):
        raise ValueError("该消息没有可识别的公开图片预览")
    state = status()
    if not state["available"]:
        raise OcrUnavailable(state["reason"])
    if state["stopping"]:
        raise _store().ScanBusyError("OCR 监测正在停止，请稍后重试")
    if job.get("status") == "processing":
        raise _store().ScanBusyError("图片 OCR 正在处理中")
    if job.get("status") != "pending":
        _store().retry_ocr(message_id)
        job = _store().get_ocr_job(message_id)
        if job is None:
            raise _store().NotFoundError("消息不存在")
    start_monitor()
    _wake.set()
    return {"message_id": message_id, "input_version": job["input_version"], "status": "pending"}


def main() -> int:
    if sys.argv[1:] == ["--child"]:
        if os.name != "nt":
            try:
                os.nice(10)
            except OSError:
                pass
        try:
            data = sys.stdin.read(MAX_CHILD_INPUT + 1)
            if len(data) > MAX_CHILD_INPUT:
                raise ValueError("OCR child input exceeds limit")
            payload = json.loads(data)
            with redirect_stdout(sys.stderr):
                result = _child_job(payload)
        except Exception:
            result = {"ok": False, "kind": "engine", "error": "本地 OCR 子进程未正常完成", "images_processed": 0}
        print(json.dumps(result, ensure_ascii=True))
        return 0
    if sys.argv[1:] == ["--check"]:
        state = status()
        if state["available"]:
            try:
                result = _run_child({"check": True})
                state.update(available=result["ok"], engine_verified=result["ok"], reason="" if result["ok"] else result["error"])
            except OcrUnavailable as exc:
                state.update(available=False, reason=str(exc))
        print(json.dumps(state, ensure_ascii=True))
        return 0 if state["available"] else 1
    print("Usage: python -m darkweb_collector.telegram_ocr --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
