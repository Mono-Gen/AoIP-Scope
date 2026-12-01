"""
記録時刻が塊（バースト）で並んでいるストリームを検出する。

多くはキャプチャしたホストの NIC / ドライバがパケットをまとめて記録する「まとめ打ち」が原因で、その場合の Jitter は
ネットワークではなくキャプチャ環境の癖を表す。ただし送信側のバースト送信やスイッチのバッファでも同じ形になり得るので、
原因は断定せず「可能性が高い」と注意を出すだけにする。時刻の補正はしない。
"""
from statistics import median
from typing import Optional

# 公称間隔のこの割合より短い間隔を「詰まった間隔」とみなす
SHORT_GAP_RATIO = 0.25
# 詰まった間隔がこの割合以上ならまとめ打ちと判定する。
# 根拠（2026-12-01 の実測）: 正常な等間隔の記録では 0%、ホストで記録した実機 AVB キャプチャ 2 本では 98% と 99%。
# 境界から十分離れた 50% に置く。
BATCHED_FRACTION = 0.5
# これより少ないパケット数では統計として不安定なので判定しない
MIN_PACKETS = 100
# 実測の平均間隔が公称間隔からこの割合以上ずれていたら、公称間隔（ptime）自体が当てにならないとみなして判定しない。
# まとめ打ちは記録のタイミングを詰めるだけで平均レートは変えないため、正しい ptime なら平均間隔はほぼ一致する
# （実機 AVB: 公称 0.125 ms、平均 0.123 ms）。SDP に a=ptime が無く既定値 1.0 ms が入った 125 us の
# ストリームなどを誤って「まとめ打ち」と判定しないための確認。
MAX_RATE_MISMATCH = 0.5


def assess(timestamps, nominal_interval_ms: Optional[float]) -> Optional[dict]:
    """記録時刻（秒）の並びと公称間隔（ms）から判定結果を返す。判定できないときは None。"""
    if not nominal_interval_ms or nominal_interval_ms <= 0 or len(timestamps) < MIN_PACKETS:
        return None
    # 複数インターフェースを結合した pcapng では時刻が前後することがあるので、並べ替えてから間隔を取る
    ts = sorted(timestamps)
    mean_gap_ms = (ts[-1] - ts[0]) * 1000.0 / (len(ts) - 1)
    if abs(mean_gap_ms - nominal_interval_ms) > nominal_interval_ms * MAX_RATE_MISMATCH:
        return None
    gaps_ms = [(b - a) * 1000.0 for a, b in zip(ts, ts[1:])]
    threshold = nominal_interval_ms * SHORT_GAP_RATIO
    short = sum(1 for g in gaps_ms if g < threshold)
    fraction = short / len(gaps_ms)
    return {
        "batched": fraction >= BATCHED_FRACTION,
        "short_gap_fraction": round(fraction, 3),
        "median_gap_ms": round(median(gaps_ms), 4),
        "nominal_interval_ms": round(nominal_interval_ms, 4),
    }
