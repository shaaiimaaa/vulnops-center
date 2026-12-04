"""Minimal DefectDojo API v2 client. DefectDojo stays the single source of truth:
the AI engine only reads findings and writes notes."""
import requests

from . import config


class DojoError(RuntimeError):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


class DojoClient:
    def __init__(self, base_url: str = None, token: str = None, timeout: float = None):
        self.base = f"{(base_url or config.DOJO_URL).rstrip('/')}/api/v2"
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Token {token if token is not None else config.DOJO_API_TOKEN}",
                                     "Accept": "application/json"})
        self.timeout = timeout or config.DOJO_TIMEOUT
        self._product_cache: dict[int, str | None] = {}
        self._test_cache: dict[int, int | None] = {}

    def _get(self, path: str, params: dict | None = None):
        try:
            r = self.session.get(f"{self.base}{path}", params=params, timeout=self.timeout)
        except requests.RequestException as exc:
            raise DojoError(f"DefectDojo unreachable: {exc.__class__.__name__}") from exc
        if r.status_code == 404:
            raise DojoError("Not found in DefectDojo", 404)
        if not r.ok:
            raise DojoError(f"DefectDojo returned HTTP {r.status_code}", 502)
        return r.json()

    def ping(self) -> bool:
        try:
            self._get("/user_profile/")
            return True
        except DojoError:
            return False

    def finding(self, finding_id: int) -> dict:
        return self._get(f"/findings/{int(finding_id)}/")

    def findings(self, **filters) -> list[dict]:
        params = {"limit": 100, **{k: v for k, v in filters.items() if v not in (None, "")}}
        out, url_path = [], "/findings/"
        data = self._get(url_path, params)
        out.extend(data.get("results", []))
        while data.get("next"):
            nxt = data["next"].split("/api/v2", 1)[-1]
            data = self._get(nxt)
            out.extend(data.get("results", []))
        return out

    def product_criticality(self, finding: dict) -> str | None:
        """test -> engagement -> product.business_criticality (cached)."""
        test_id = finding.get("test")
        if not test_id:
            return None
        try:
            if test_id not in self._test_cache:
                test = self._get(f"/tests/{int(test_id)}/")
                eng = self._get(f"/engagements/{int(test['engagement'])}/")
                self._test_cache[test_id] = eng.get("product")
            product_id = self._test_cache[test_id]
            if product_id is None:
                return None
            if product_id not in self._product_cache:
                self._product_cache[product_id] = self._get(f"/products/{int(product_id)}/").get("business_criticality")
            return self._product_cache[product_id]
        except DojoError:
            return None

    def notes(self, finding_id: int) -> list[dict]:
        data = self._get(f"/findings/{int(finding_id)}/notes/")
        if isinstance(data, dict):
            return data.get("notes") or data.get("results") or []
        return data or []

    def add_note(self, finding_id: int, entry: str) -> dict:
        try:
            r = self.session.post(f"{self.base}/findings/{int(finding_id)}/notes/",
                                  json={"entry": entry, "private": False}, timeout=self.timeout)
        except requests.RequestException as exc:
            raise DojoError(f"DefectDojo unreachable: {exc.__class__.__name__}") from exc
        if r.status_code not in (200, 201):
            raise DojoError(f"Note creation failed: HTTP {r.status_code}", 502)
        return r.json()
