import base64
import datetime
import hashlib
import hmac
import time
import json
import os
import re
import numpy as np
import pandas as pd
import requests
import streamlit as st
import yfinance as yf

st.set_page_config(
    page_title="스마트 자산배분 포트폴리오 앱",
    page_icon="⚖️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
    .block-container { padding-top: 1.5rem; padding-bottom: 3rem; max-width: 580px; }
    .summary-card { background-color: #f8f9fa; border-radius: 12px; padding: 16px; border: 1px solid #e9ecef; margin-bottom: 12px; }
    .vix-banner { background-color: #e8f5e9; color: #1b5e20; padding: 10px 14px; border-radius: 8px; font-weight: 600; font-size: 0.9rem; margin-bottom: 12px; }
    .user-badge { background-color: #eef2ff; color: #3730a3; padding: 8px 12px; border-radius: 8px; font-size: 0.85rem; font-weight: 600; margin-bottom: 10px; }
    </style>
    """,
    unsafe_allow_html=True,
)


def get_github_config():
    try:
        token = st.secrets.get("GITHUB_TOKEN", "")
        repo = st.secrets.get("GITHUB_REPO", "scarecrow-droid5014/PortfolioShare")
    except FileNotFoundError:
        return "", "scarecrow-droid5014/PortfolioShare"
    return token, repo


def sanitize_username(username: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9가-힣_-]", "", str(username or "").strip().lower())
    return cleaned[:30]


def query_value(value) -> str:
    """주소 파라미터가 여러 개로 들어와도 문자열 하나로 안전하게 바꿉니다."""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else ""
    return str(value or "")


PBKDF2_ITERATIONS = 600_000
AUTO_LOGIN_VERSION = "portfolio_auto_v3"
AUTO_LOGIN_TTL = 30 * 24 * 60 * 60
LEGACY_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")


def hash_pin(pin: str) -> str:
    """새 PIN을 PBKDF2-HMAC-SHA256(계정마다 다른 salt)으로 저장합니다. 형식: salt_hex:digest_hex"""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.strip().encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}:{digest.hex()}"


def is_legacy_pin_hash(stored_hash: str) -> bool:
    """예전 방식(salt 없이 SHA-256 한 번)으로 저장된 PIN 해시인지 확인합니다."""
    return LEGACY_SHA256_PATTERN.fullmatch((stored_hash or "").strip().lower()) is not None


def verify_pin(pin: str, stored_hash: str) -> bool:
    """새 PBKDF2 해시와 예전 SHA-256 해시를 모두 검증합니다(기존 계정 그대로 로그인)."""
    pin = (pin or "").strip()
    stored_hash = (stored_hash or "").strip()
    if not pin or not stored_hash:
        return False
    if is_legacy_pin_hash(stored_hash):
        legacy_digest = hashlib.sha256(pin.encode("utf-8")).hexdigest()
        return hmac.compare_digest(legacy_digest, stored_hash.lower())
    try:
        salt_hex, expected = stored_hash.split(":", 1)
        digest = hashlib.pbkdf2_hmac(
            "sha256", pin.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ITERATIONS
        )
        return hmac.compare_digest(digest.hex(), expected.lower())
    except (AttributeError, ValueError):
        return False


def get_auto_login_secret() -> str:
    """자동 로그인 토큰 서명에만 쓰는 서버 비밀값. 저장소에 커밋되지 않습니다."""
    try:
        secret = st.secrets.get("AUTO_LOGIN_SECRET", "")
    except FileNotFoundError:
        secret = ""
    if secret:
        return str(secret)
    token, _ = get_github_config()
    return token or ""


def sign_auto_token(username: str, pin_hash: str, expires: int) -> str:
    secret_value = get_auto_login_secret()
    secret = hashlib.sha256((AUTO_LOGIN_VERSION + ':' + secret_value).encode()).digest() if secret_value else None
    if not secret:
        return ""
    message = json.dumps([username, pin_hash, expires], ensure_ascii=False, separators=(",", ":"))
    return hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()


def make_auto_token(username: str, pin_hash: str) -> str:
    expires = int(time.time()) + AUTO_LOGIN_TTL
    signature = sign_auto_token(username, pin_hash, expires)
    return f"v2.{expires}.{signature}" if signature else ""


def verify_auto_token(username: str, pin_hash: str, token: str) -> bool:
    if is_legacy_pin_hash(pin_hash) or not re.fullmatch(r"v2\.[0-9]{1,12}\.[0-9a-f]{64}", token):
        return False
    _, expires_text, signature = token.split(".")
    expires = int(expires_text)
    now = int(time.time())
    if not now < expires <= now + AUTO_LOGIN_TTL:
        return False
    expected = sign_auto_token(username, pin_hash, expires)
    return bool(expected) and hmac.compare_digest(expected, signature)


def migrate_pin(username: str, existing_data: dict, sha: str, new_hash: str):
    # Update only the PIN field, preserving every existing investment field.
    token, repo = get_github_config()
    if not token or not sha:
        return None, "인증 전환에 필요한 저장소 정보가 없습니다."
    payload = dict(existing_data)
    payload["pin_hash"] = new_hash
    url = f"https://api.github.com/repos/{repo}/contents/portfolio_data/{sanitize_username(username)}.json"
    body = {"message": "Upgrade PIN hash", "sha": sha,
            "content": base64.b64encode(json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")).decode("utf-8")}
    try:
        response = requests.put(url, headers={"Authorization": f"token {token}", "Accept": "application/vnd.github.v3+json"}, json=body, timeout=10)
        if response.status_code == 200:
            new_sha = response.json().get("content", {}).get("sha")
            if new_sha:
                return new_sha, None
    except (requests.RequestException, ValueError):
        pass
    return None, "인증 전환을 저장하지 못했습니다. 기존 데이터는 덮어쓰지 않았습니다. 다시 로그인해 주세요."


def apply_remember_me(remember: bool, username: str, pin_hash: str) -> None:
    """자동 로그인을 원하면 서명된 토큰을 주소에만 남깁니다(서명 키가 없으면 조용히 건너뜁니다)."""
    if not remember:
        return
    auto = make_auto_token(username, pin_hash)
    if auto:
        st.query_params["u"] = username
        st.query_params["k"] = auto


def load_user_from_github(username: str):
    token, repo = get_github_config()
    if not token:
        return None, None, "Streamlit Secrets에 GITHUB_TOKEN이 설정되지 않았습니다."

    safe_user = sanitize_username(username)
    if not safe_user:
        return None, None, "올바른 닉네임을 입력해 주세요."

    url = f"https://api.github.com/repos/{repo}/contents/portfolio_data/{safe_user}.json"
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
    }
    try:
        res = requests.get(url, headers=headers, timeout=10)
    except requests.RequestException:
        return None, None, "GitHub에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요."
    if res.status_code == 200:
        body = res.json()
        raw_content = base64.b64decode(body["content"]).decode("utf-8")
        return json.loads(raw_content), body["sha"], None
    elif res.status_code == 404:
        return None, None, None
    else:
        return None, None, f"GitHub 조회 오류 ({res.status_code}): {res.text}"


def save_user_to_github(username: str, pin_hash: str, state_data: dict, sha: str = None):
    token, repo = get_github_config()
    if not token:
        return None, "Streamlit Secrets에 GITHUB_TOKEN이 설정되지 않았습니다."

    safe_user = sanitize_username(username)
    url = f"https://api.github.com/repos/{repo}/contents/portfolio_data/{safe_user}.json"
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
    }

    if not sha:
        check_res = requests.get(url, headers=headers, timeout=10)
        if check_res.status_code != 404:
            return None, "계정이 이미 존재하거나 조회에 실패했습니다. 다시 로그인해 주세요."

    payload_obj = {
        "username": safe_user,
        "pin_hash": pin_hash,
        "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "data": state_data,
    }
    encoded_content = base64.b64encode(
        json.dumps(payload_obj, ensure_ascii=False, indent=2).encode("utf-8")
    ).decode("utf-8")

    body = {
        "message": f"Update portfolio data: {safe_user}",
        "content": encoded_content,
    }
    if sha:
        body["sha"] = sha

    put_res = requests.put(url, headers=headers, json=body, timeout=10)
    if put_res.status_code in (200, 201):
        new_sha = put_res.json().get("content", {}).get("sha")
        return new_sha, None
    else:
        return sha, f"GitHub 저장 실패 ({put_res.status_code}): {put_res.text}"


@st.cache_data(ttl=1800)
def fetch_market_indicators():
    vix_val = 15.0
    fx_val = 1380.0
    try:
        vix_df = yf.download("^VIX", period="5d", interval="1d", progress=False, auto_adjust=False)
        if isinstance(vix_df.columns, pd.MultiIndex):
            vix_df.columns = vix_df.columns.get_level_values(0)
        if not vix_df.empty:
            vix_val = round(float(vix_df["Close"].dropna().iloc[-1]), 2)
    except Exception:
        pass

    try:
        fx_df = yf.download("KRW=X", period="5d", interval="1d", progress=False, auto_adjust=False)
        if isinstance(fx_df.columns, pd.MultiIndex):
            fx_df.columns = fx_df.columns.get_level_values(0)
        if not fx_df.empty:
            fx_val = round(float(fx_df["Close"].dropna().iloc[-1]), 2)
    except Exception:
        pass

    return vix_val, fx_val


def fetch_krx_close(ticker, now):
    from pykrx import stock

    end = now.date()
    if now.hour < 16:
        end -= datetime.timedelta(days=1)
    start = end - datetime.timedelta(days=14)

    try:
        frame = stock.get_market_ohlcv_by_date(
            start.strftime("%Y%m%d"), end.strftime("%Y%m%d"), ticker, adjusted=True
        )
        closes = pd.to_numeric(frame.get("종가", pd.Series(dtype=float)), errors="coerce")
        closes = closes[np.isfinite(closes) & (closes > 0)].sort_index()
        if not closes.empty:
            return int(closes.iloc[-1]), pd.Timestamp(closes.index[-1]).date()
    except Exception as exc:
        raise ValueError(f"{ticker}의 네이버 금융 시세 조회에 실패했습니다.") from exc

    raise ValueError(f"{ticker}의 최근 종가를 찾지 못했습니다.")


def calc_dynamic_cash_ratio(vix: float, max_cash_pct: float, use_vix_rule: bool) -> float:
    if not use_vix_rule:
        return float(max_cash_pct)
    raw_pct = 20.0 - (vix * 0.5)
    return float(np.clip(raw_pct, 0.0, max_cash_pct))


DEFAULT_ASSETS = [
    {"name": "미국채10년", "weight": 15.0},
    {"name": "국고채10년", "weight": 15.0},
    {"name": "타이거200", "weight": 20.0},
    {"name": "나스닥100", "weight": 15.0},
    {"name": "금", "weight": 15.0},
    {"name": "S&P500", "weight": 20.0},
]

DEFAULT_STATE = {
    "max_cash_pct": 15.0,
    "use_vix_rule": True,
    "rebalance_day": 20,
    "assets": DEFAULT_ASSETS,
    "latest_values": {a["name"]: 0 for a in DEFAULT_ASSETS},
    "latest_cash": 0,
    "total_principal": 0,
    "history": [],
}

st.title("⚖️ 스마트 자산배분 포트폴리오")

live_vix, live_fx = fetch_market_indicators()
st.caption(f"실시간 VIX: {live_vix:.2f} · 원/달러 환율: {live_fx:,.2f}원")

if "pf_user" not in st.session_state:
    st.session_state.pf_user = ""
if "pf_pin_hash" not in st.session_state:
    st.session_state.pf_pin_hash = ""
if "pf_sha" not in st.session_state:
    st.session_state.pf_sha = None
if "pf_state" not in st.session_state:
    st.session_state.pf_state = json.loads(json.dumps(DEFAULT_STATE))

qp_user = query_value(st.query_params.get("u", ""))
qp_key = query_value(st.query_params.get("k", ""))
qp_user_prefill = sanitize_username(qp_user) if qp_user else ""
if not st.session_state.pf_user and qp_user_prefill and qp_key:
    existing_data, sha, err = load_user_from_github(qp_user_prefill)
    if existing_data and not err:
        stored_hash = existing_data.get("pin_hash", "")
        if verify_auto_token(qp_user_prefill, stored_hash, qp_key):
            merged = json.loads(json.dumps(DEFAULT_STATE))
            merged.update(existing_data.get("data", {}))
            st.session_state.pf_user = qp_user_prefill
            st.session_state.pf_pin_hash = stored_hash
            st.session_state.pf_sha = sha
            st.session_state.pf_state = merged

if not st.session_state.pf_user:
    with st.expander("🔑 내 포트폴리오 불러오기 (또는 새 사용자 등록)", expanded=True):
        st.caption("닉네임과 비밀번호(PIN)를 입력하면 클라우드에 내 비중 설정과 리밸런싱 히스토리가 영구 저장됩니다.")
        if qp_key:
            st.info(
                "🔒 보안을 위해 자동 로그인 링크가 새 방식으로 바뀌었습니다. "
                "예전에 저장한 링크라면 닉네임은 그대로 두고 비밀번호(PIN)만 한 번 입력해 주세요."
            )
        with st.form("pf_login_form"):
            lc1, lc2 = st.columns(2)
            in_user = lc1.text_input(
                "닉네임 (영문/한글/숫자)", value=qp_user_prefill, placeholder="예: lucas"
            )
            in_pin = lc2.text_input("비밀번호 (PIN)", type="password", placeholder="4자리 이상")
            remember_me = st.checkbox("📱 이 기기에서 자동 로그인 유지", value=True, help="자동 로그인 링크는 30일 동안 유효합니다.")
            login_btn = st.form_submit_button("📂 불러오기 / 새 포트폴리오 시작", use_container_width=True)

            if login_btn:
                safe_u = sanitize_username(in_user)
                if not safe_u or len(in_pin.strip()) < 4:
                    st.warning("닉네임과 4자리 이상의 비밀번호(PIN)를 입력해 주세요.")
                else:
                    existing_data, sha, err = load_user_from_github(safe_u)
                    if err:
                        st.error(err)
                    elif existing_data is not None:
                        stored_hash = existing_data.get("pin_hash", "")
                        if not verify_pin(in_pin, stored_hash):
                            st.error("비밀번호(PIN)가 일치하지 않습니다.")
                        else:
                            if is_legacy_pin_hash(stored_hash):
                                new_hash = hash_pin(in_pin)
                                sha, migration_error = migrate_pin(safe_u, existing_data, sha, new_hash)
                                if migration_error:
                                    st.error(migration_error)
                                    st.stop()
                                stored_hash = new_hash
                            merged = json.loads(json.dumps(DEFAULT_STATE))
                            merged.update(existing_data.get("data", {}))
                            st.session_state.pf_user = safe_u
                            st.session_state.pf_pin_hash = stored_hash
                            st.session_state.pf_sha = sha
                            st.session_state.pf_state = merged
                            apply_remember_me(remember_me, safe_u, stored_hash)
                            st.rerun()
                    else:
                        p_hash = hash_pin(in_pin)
                        init_data = json.loads(json.dumps(DEFAULT_STATE))
                        new_sha, save_err = save_user_to_github(safe_u, p_hash, init_data, None)
                        if save_err:
                            st.error(save_err)
                        else:
                            st.session_state.pf_user = safe_u
                            st.session_state.pf_pin_hash = p_hash
                            st.session_state.pf_sha = new_sha
                            st.session_state.pf_state = init_data
                            apply_remember_me(remember_me, safe_u, p_hash)
                            st.rerun()
else:
    uc1, uc2 = st.columns([3, 1])
    uc1.markdown(
        f'<div class="user-badge">👤 접속 계정: <b>{st.session_state.pf_user}</b> (클라우드 자동 동기화 중)</div>',
        unsafe_allow_html=True,
    )
    if uc2.button("로그아웃", use_container_width=True):
        st.session_state.pf_user = ""
        st.session_state.pf_pin_hash = ""
        st.session_state.pf_sha = None
        st.session_state.pf_state = json.loads(json.dumps(DEFAULT_STATE))
        st.query_params.clear()
        st.rerun()

state = st.session_state.pf_state
assets = state.get("assets", DEFAULT_ASSETS)
max_cash_pct = float(state.get("max_cash_pct", 15.0))
use_vix_rule = bool(state.get("use_vix_rule", True))
rebalance_day = int(state.get("rebalance_day", 20))

# 리밸런싱 자동 반영 직후 위젯 렌더링 전에 세션 값 동기화
if st.session_state.pop("sync_after_rebalance", False):
    st.session_state["reb_cur_cash"] = int(state.get("latest_cash", 0))
    account = st.session_state.pf_user
    for idx, item in enumerate(assets):
        st.session_state[f"cfg_quantity_{account}_{idx}"] = int(item.get("quantity", 0))

tab_reb, tab_cfg, tab_hist = st.tabs(["⚖️ 리밸런싱 계산기", "⚙️ 포트폴리오 비중 설정", "📈 수익률 및 히스토리"])

with tab_reb:
    st.caption(f"정기 리밸런싱 기준일: 매달 {rebalance_day}일 · VIX 연동 가변 현금비중 적용")

    vc1, vc2, vc3 = st.columns(3)
    input_vix = vc1.number_input("적용 VIX 지수", min_value=5.0, max_value=90.0, value=float(live_vix), step=0.1)
    input_fx = vc2.number_input("적용 환율 (원/$)", min_value=900.0, max_value=2000.0, value=float(live_fx), step=1.0)
    hedge_pct = vc3.number_input("환헷지 비율 (%)", min_value=0, max_value=100, value=100, step=10)

    target_cash_pct = calc_dynamic_cash_ratio(input_vix, max_cash_pct, use_vix_rule)
    st.markdown(
        f"""
        <div class="vix-banner">
            📊 VIX <b>{input_vix:.2f}</b> 기준 → 목표 현금비중: <b>{target_cash_pct:.2f}%</b> (주식·자산 배분 비중: <b>{100.0 - target_cash_pct:.2f}%</b>)
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("1️⃣ 현재 계좌 잔고 입력", expanded=False):
        saved_cash = int(state.get("latest_cash", 0))
        base_principal = int(state.get("total_principal", 0))

        c_top1, c_top2 = st.columns(2)
        cur_cash = c_top1.number_input(
            "현재 예수금 (원)",
            min_value=0,
            value=saved_cash,
            step=10000,
            key="reb_cur_cash",
            help="입금 완료된 금액이 포함된 현재 계좌의 총 예수금을 입력하세요.",
        )
        add_deposit = c_top2.number_input(
            "이번 달 추가 투입금 (원)",
            min_value=0,
            value=0,
            step=50000,
            help="총 자산에는 중복 합산되지 않고, 누적 원금 계산에만 더해집니다.",
        )

    missing_tickers = [a["name"] for a in assets if not a.get("ticker")]
    tickers = list(dict.fromkeys(a["ticker"] for a in assets if a.get("ticker")))
    if missing_tickers:
        st.info(
            "포트폴리오 비중 설정에서 종목코드와 보유 수량을 저장해 주세요. "
            f"미설정 종목: {', '.join(missing_tickers)}"
        )

    if st.button("🔄 현재 평가금 갱신", use_container_width=True, disabled=bool(missing_tickers) or not assets):
        now = pd.Timestamp.now(tz="Asia/Seoul")
        quotes = {}
        failed = []
        with st.spinner("pykrx로 네이버 금융 종가를 조회하는 중입니다."):
            for ticker in tickers:
                try:
                    close, trade_date = fetch_krx_close(ticker, now)
                    quotes[ticker] = [close, trade_date.isoformat()]
                except (ImportError, ValueError) as exc:
                    failed.append(str(exc) if isinstance(exc, ValueError) else "pykrx 설치가 필요합니다.")
                    if isinstance(exc, ImportError):
                        break

        updated_state = {**state, "latest_cash": int(cur_cash)}
        if failed:
            st.error(" ".join(failed))
            if tickers and all(ticker in state.get("latest_quotes", {}) for ticker in tickers):
                st.info("새 시세를 가져오지 못해 마지막으로 저장된 종가를 표시합니다.")
        else:
            updated_state["latest_quotes"] = quotes

        if updated_state != state:
            save_error = None
            if st.session_state.pf_user:
                try:
                    new_sha, save_error = save_user_to_github(
                        st.session_state.pf_user,
                        st.session_state.pf_pin_hash,
                        updated_state,
                        st.session_state.pf_sha,
                    )
                except requests.RequestException:
                    save_error = "GitHub에 연결하지 못했습니다. 다시 갱신해 주세요."
                if not save_error:
                    st.session_state.pf_sha = new_sha

            if save_error:
                st.error(f"갱신 내용 저장 실패 · {save_error}")
            else:
                st.session_state.pf_state = state = updated_state
                if not st.session_state.pf_user:
                    st.info("이 세션에 반영했습니다. 새로고침 후에도 유지하려면 로그인해 주세요.")

    st.divider()
    st.subheader("2️⃣ 리밸런싱 주문 가이드")
    saved_quotes = state.get("latest_quotes", {})
    if missing_tickers or not tickers or any(ticker not in saved_quotes for ticker in tickers):
        st.info("현재 평가금 갱신 버튼으로 종가를 한 번 불러오면 주문 가이드가 표시됩니다.")
    else:
        quotes = {ticker: saved_quotes[ticker] for ticker in tickers}
        current_vals = {
            a["name"]: quotes[a["ticker"]][0] * a.get("quantity", 0) if a.get("quantity", 0) > 0 else 0
            for a in assets
        }
        if quotes:
            close_dates = sorted({date for _, date in quotes.values()})
            st.caption(f"네이버 금융 수정종가 기준 거래일 · {', '.join(close_dates)}")

        eval_sum = sum(current_vals.values())
        total_asset = eval_sum + cur_cash
        new_principal = base_principal + add_deposit
        cum_profit = total_asset - new_principal
        total_ret_pct = (cum_profit / new_principal * 100.0) if new_principal > 0 else 0.0

        target_cash_amt = round(total_asset * (target_cash_pct / 100.0))
        investable_amt = total_asset - target_cash_amt
        cash_diff = target_cash_amt - cur_cash

        m1, m2, m3 = st.columns(3)
        with m1:
            st.markdown(
                f"""
                <div class="summary-card" style="text-align:center; padding:12px;">
                    <div style="font-size:0.8rem; color:#6c757d; font-weight:600;">총 자산</div>
                    <div style="font-size:1.05rem; font-weight:800; color:#111; margin:4px 0; word-break:break-all;">{total_asset:,.0f}원</div>
                    <div style="font-size:0.75rem; color:#0d6efd;">원금 {new_principal:,.0f}원</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with m2:
            st.markdown(
                f"""
                <div class="summary-card" style="text-align:center; padding:12px;">
                    <div style="font-size:0.8rem; color:#6c757d; font-weight:600;">누적 수익금</div>
                    <div style="font-size:1.05rem; font-weight:800; color:{'#198754' if cum_profit >= 0 else '#dc3545'}; margin:4px 0; word-break:break-all;">{cum_profit:+,.0f}원</div>
                    <div style="font-size:0.75rem; color:#6c757d;">{total_ret_pct:+.2f}%</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with m3:
            st.markdown(
                f"""
                <div class="summary-card" style="text-align:center; padding:12px;">
                    <div style="font-size:0.8rem; color:#6c757d; font-weight:600;">목표 예수금</div>
                    <div style="font-size:1.05rem; font-weight:800; color:#111; margin:4px 0; word-break:break-all;">{target_cash_amt:,.0f}원</div>
                    <div style="font-size:0.75rem; color:#d63384;">{cash_diff:+,.0f}원 필요</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        total_weight = sum(float(x["weight"]) for x in assets)
        reb_rows = []
        trade_deltas = {}
        estimated_cash_delta = 0

        for item in assets:
            a_name = item["name"]
            w_pct = float(item["weight"])
            norm_ratio = (w_pct / total_weight) if total_weight > 0 else 0.0
            cur_v = current_vals[a_name]
            tgt_v = round(investable_amt * norm_ratio)
            diff_v = tgt_v - cur_v
            cur_share_pct = (cur_v / investable_amt * 100.0) if investable_amt > 0 else 0.0

            close = quotes[item["ticker"]][0]
            order_quantity = abs(diff_v) // close
            if order_quantity == 0:
                action_str = "➖ 유지"
                signed_qty = 0
            elif diff_v > 0:
                estimated_amount = order_quantity * close
                action_str = f"🟢 {order_quantity:,}주 매수 (약 {estimated_amount:,}원)"
                signed_qty = int(order_quantity)
            else:
                estimated_amount = order_quantity * close
                action_str = f"🔴 {order_quantity:,}주 매도 (약 {estimated_amount:,}원)"
                signed_qty = -int(order_quantity)

            trade_deltas[a_name] = signed_qty
            estimated_cash_delta -= signed_qty * close

            reb_rows.append(
                {
                    "종목명": a_name,
                    "종목코드": item["ticker"],
                    "보유 수량": item.get("quantity", 0),
                    "종가": f"{close:,}원",
                    "목표비중": f"{w_pct:.1f}%",
                    "현재비중": f"{cur_share_pct:.1f}%",
                    "현재평가금": f"{cur_v:,.0f}원",
                    "목표평가금": f"{tgt_v:,.0f}원",
                    "매매가이드": action_str,
                }
            )

        reb_rows.insert(
            0,
            {
                "종목명": "현금(예수금)",
                "목표비중": f"{target_cash_pct:.2f}%",
                "현재비중": f"{(cur_cash / total_asset * 100.0) if total_asset > 0 else 0.0:.2f}%",
                "현재평가금": f"{cur_cash:,.0f}원",
                "목표평가금": f"{target_cash_amt:,.0f}원",
                "매매가이드": f"{cash_diff:+,.0f}원",
            },
        )

        df_reb = pd.DataFrame(reb_rows)
        st.dataframe(df_reb, use_container_width=True, hide_index=True)
        st.caption("주문 수량과 예상 금액은 조회한 종가 기준이며, 수수료는 제외됩니다.")

        has_trades = any(q != 0 for q in trade_deltas.values())
        if st.button("✅ 리밸런싱 완료 (보유 수량 자동 반영)", use_container_width=True, disabled=not has_trades):
            new_assets = []
            for item in assets:
                delta = trade_deltas.get(item["name"], 0)
                updated_qty = max(0, int(item.get("quantity", 0)) + delta)
                new_assets.append({**item, "quantity": updated_qty})

            new_cash_est = max(0, int(cur_cash + estimated_cash_delta))
            updated_state = {
                **state,
                "assets": new_assets,
                "latest_cash": new_cash_est,
            }

            save_err = None
            if st.session_state.pf_user:
                new_sha, save_err = save_user_to_github(
                    st.session_state.pf_user,
                    st.session_state.pf_pin_hash,
                    updated_state,
                    st.session_state.pf_sha,
                )
                if not save_err:
                    st.session_state.pf_sha = new_sha

            if save_err:
                st.error(f"수량 반영 저장 실패 · {save_err}")
            else:
                st.session_state.pf_state = updated_state
                st.session_state["sync_after_rebalance"] = True
                st.rerun()

        rec_date = st.date_input("기록 날짜", value=datetime.date.today())
        if st.button("💾 오늘 리밸런싱 내역 저장하기", use_container_width=True):
            record_entry = {
                "날짜": rec_date.strftime("%Y-%m-%d"),
                "총자산": int(total_asset),
                "원금": int(new_principal),
                "총수익률(%)": round(total_ret_pct, 2),
                "누적수익금": int(cum_profit),
                "추가투입": int(add_deposit),
                "예수금": int(cur_cash),
                "목표예수금": int(target_cash_amt),
                "평가금": int(eval_sum),
                "VIX": float(input_vix),
                "현금비중(%)": round(target_cash_pct, 2),
                "환율": float(input_fx),
                "환헷지(%)": int(hedge_pct),
                "종목별평가금": current_vals,
            }

            history = state.get("history", [])
            date_key = record_entry["날짜"]
            history = [h for h in history if h.get("날짜") != date_key]
            history.append(record_entry)
            history = sorted(history, key=lambda x: x["날짜"])

            state["latest_values"] = current_vals
            state["latest_cash"] = int(cur_cash)
            state["total_principal"] = int(new_principal)
            state["history"] = history
            st.session_state.pf_state = state

            if st.session_state.pf_user:
                new_sha, err = save_user_to_github(
                    st.session_state.pf_user,
                    st.session_state.pf_pin_hash,
                    state,
                    st.session_state.pf_sha,
                )
                if err:
                    st.error(err)
                else:
                    st.session_state.pf_sha = new_sha
                    st.success(f"{date_key} 포트폴리오 기록이 클라우드에 저장되었습니다!")
                    st.rerun()
            else:
                st.warning("로그인하지 않아 현재 브라우저 세션에만 임시 반영되었습니다.")

with tab_cfg:
    st.subheader("⚙️ 현금 규칙 및 보유 종목 편집")
    with st.form("pf_config_form"):
        cc1, cc2, cc3 = st.columns(3)
        new_max_cash = cc1.number_input("최대 현금비중 (%)", min_value=0.0, max_value=50.0, value=max_cash_pct, step=1.0)
        new_use_vix = cc2.selectbox("VIX 연동 가변 현금", options=[True, False], index=0 if use_vix_rule else 1, format_func=lambda x: "사용 (20-0.5×VIX)" if x else "고정 비중")
        new_reb_day = cc3.number_input("매월 리밸런싱 일자", min_value=1, max_value=31, value=rebalance_day, step=1)

        new_principal_cfg = st.number_input(
            "누적 원금 (원)",
            min_value=0,
            value=int(state.get("total_principal", 0)),
            step=100000,
            help="초기 원금을 입력하거나 누적 원금을 직접 수정할 때만 변경하세요.",
        )

        edited_assets = []
        for i in range(15):
            asset = assets[i] if i < len(assets) else {}
            account = st.session_state.pf_user
            st.divider()
            ac1, ac2 = st.columns([2, 1])
            n_val = ac1.text_input(f"종목 {i + 1}", value=asset.get("name", ""), key=f"cfg_name_{account}_{i}", placeholder="종목명 입력")
            w_val = ac2.number_input(f"비중 (%) #{i + 1}", min_value=0.0, max_value=100.0, value=float(asset.get("weight", 0)), step=1.0, key=f"cfg_w_{account}_{i}")
            ac3, ac4 = st.columns([2, 1])
            ticker = ac3.text_input(f"종목코드 #{i + 1}", value=asset.get("ticker", ""), key=f"cfg_ticker_{account}_{i}", placeholder="예: 005930", max_chars=6)
            quantity = ac4.number_input(f"보유 수량 (주) #{i + 1}", min_value=0, value=int(asset.get("quantity", 0)), step=1, key=f"cfg_quantity_{account}_{i}")
            if n_val.strip() or w_val or ticker.strip() or quantity:
                edited_assets.append({
                    "name": n_val.strip(),
                    "weight": float(w_val),
                    "ticker": ticker.strip().upper(),
                    "quantity": int(quantity),
                })

        weight_sum = sum(x["weight"] for x in edited_assets)
        if abs(weight_sum - 100.0) < 0.01:
            st.success(f"현재 종목 비중 합계: **{weight_sum:.1f}%** (정상)")
        else:
            st.warning(f"현재 종목 비중 합계: **{weight_sum:.1f}%** (100%로 맞추는 것을 권장합니다)")

        save_pf_cfg = st.form_submit_button("💾 포트폴리오 구성 저장하기", use_container_width=True)
        if save_pf_cfg:
            names = [a["name"] for a in edited_assets]
            if not edited_assets or not weight_sum:
                st.error("최소 1개 종목에 목표 비중을 입력해 주세요.")
            elif not all(names) or len(set(names)) != len(names):
                st.error("입력한 각 행에 서로 다른 종목명을 입력해 주세요.")
            elif any(a["ticker"] and not re.fullmatch(r"[0-9A-Z]{6}", a["ticker"]) for a in edited_assets):
                st.error("종목코드는 6자리로 입력해 주세요. 예: 005930")
            elif any(a["quantity"] > 0 and not a["ticker"] for a in edited_assets):
                st.error("보유 수량이 있는 종목에는 종목코드를 입력해 주세요.")
            else:
                updated_state = {
                    **state,
                    "max_cash_pct": float(new_max_cash),
                    "use_vix_rule": bool(new_use_vix),
                    "rebalance_day": int(new_reb_day),
                    "total_principal": int(new_principal_cfg),
                    "assets": edited_assets,
                }
                err = None
                if st.session_state.pf_user:
                    new_sha, err = save_user_to_github(
                        st.session_state.pf_user,
                        st.session_state.pf_pin_hash,
                        updated_state,
                        st.session_state.pf_sha,
                    )
                    if not err:
                        st.session_state.pf_sha = new_sha
                if err:
                    st.error(err)
                else:
                    st.session_state.pf_state = updated_state
                    st.rerun()

with tab_hist:
    history = state.get("history", [])
    if not history:
        st.info("아직 저장된 리밸런싱 기록이 없습니다.")
    else:
        hist_df = pd.DataFrame(history)
        latest_h = hist_df.iloc[-1]

        hm1, hm2 = st.columns(2)
        hm1.metric("최신 총 자산", f"{int(latest_h['총자산']):,}원", f"{latest_h['총수익률(%)']:+.2f}%")
        hm2.metric("누적 수익금", f"{int(latest_h['누적수익금']):+,}원", f"원금 {int(latest_h['원금']):,}원")

        st.line_chart(hist_df.set_index("날짜")[["총자산", "원금"]])

        display_cols = ["날짜", "총자산", "원금", "총수익률(%)", "누적수익금", "추가투입", "예수금", "목표예수금", "VIX", "현금비중(%)", "환율"]
        avail_cols = [c for c in display_cols if c in hist_df.columns]
        st.dataframe(hist_df[avail_cols].iloc[::-1], use_container_width=True, hide_index=True)

        if st.button("🗑️ 마지막 기록 1건 삭제", use_container_width=True):
            state["history"] = history[:-1]
            st.session_state.pf_state = state
            if st.session_state.pf_user:
                new_sha, _ = save_user_to_github(
                    st.session_state.pf_user,
                    st.session_state.pf_pin_hash,
                    state,
                    st.session_state.pf_sha,
                )
                st.session_state.pf_sha = new_sha
            st.rerun()
