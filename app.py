"""PhishGuard: offline URL inference and transparent experiment evidence.

Run from the package folder: python -m streamlit run app.py
The model implementation is in engine.py. UI code does not change its scores.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from ui_helpers import (
    FRACTION_METRICS, METRIC_ALIASES, METRIC_LABELS, contribution_records,
    display_feature_value, human_bytes, number, percent, prediction_payload, safe_html,
)


ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"

st.set_page_config(
    page_title="PhishGuard · Analisis URL",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


@st.cache_resource(show_spinner=False)
def get_engine():
    from engine import load_engine
    return load_engine(ROOT)


def read_json(name: str) -> dict[str, Any]:
    path = REPORTS / name
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}


def read_table(name: str) -> pd.DataFrame:
    path = REPORTS / name
    if not path.is_file():
        return pd.DataFrame()
    try:
        frame = pd.read_csv(path)
        return frame.rename(columns={key: value for key, value in METRIC_ALIASES.items() if key in frame and value not in frame})
    except (OSError, ValueError, pd.errors.EmptyDataError):
        return pd.DataFrame()


def table_display(frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    for col in result:
        if col == "value":
            result[col] = result[col].map(lambda value: "—" if pd.isna(value) else str(value))
        elif col in FRACTION_METRICS:
            result[col] = result[col].map(percent)
        elif col == "roc_auc":
            result[col] = result[col].map(lambda x: number(x, 4))
        elif col == "inference_ms":
            result[col] = result[col].map(lambda x: number(x, 3))
        elif col == "model_size_bytes":
            result[col] = result[col].map(human_bytes)
    return result.rename(columns=METRIC_LABELS)


def metric_card(label: str, value: str, detail: str = "") -> None:
    st.markdown(
        '<div class="metric-card"><span class="metric-label">'
        + safe_html(label) + '</span><div class="metric-value">'
        + safe_html(value) + '</div><div class="metric-detail">'
        + safe_html(detail) + '</div></div>', unsafe_allow_html=True,
    )


def render_result(result: dict[str, Any]) -> None:
    flagged = result["prediction"] == 0
    css = "result-high" if flagged else "result-low"
    label = "Indikasi phishing" if flagged else "Indikasi risiko lebih rendah"
    explanation = (
        "Skor model mencapai atau melewati ambang indikasi phishing."
        if flagged else
        "Skor model berada di bawah ambang indikasi phishing."
    )
    st.markdown(
        f'<section class="result-card {css}"><div class="eyebrow">HASIL MODEL</div>'
        f'<h2>{safe_html(label)}</h2><p>{safe_html(explanation)}</p></section>',
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns([1, 1.4, 1.4])
    with c1:
        st.metric("Skor indikasi phishing", percent(result["score_phishing"]))
    with c2:
        st.metric("Hostname tujuan", result["hostname"] or "—")
    with c3:
        st.metric("Domain terdaftar", result["registrable_domain"] or "—")
    st.caption("Skor adalah keluaran model, bukan kepastian bahwa tautan aman atau berbahaya. PhishGuard tidak membuka halaman tujuan.")

    records = contribution_records(result)
    probability_units = result.get("explanation_units") == "probability"
    shap_unit = "skala skor 0–1" if probability_units else "log-odds"
    st.markdown("### Mengapa model memberi hasil ini?")
    if records:
        chart_data = pd.DataFrame(records)
        chart_data["Arah"] = chart_data["contribution"].map(
            lambda x: "Menaikkan indikasi phishing" if x > 0 else "Menurunkan indikasi phishing"
        )
        chart_data["Nilai fitur"] = chart_data["value"].map(display_feature_value)
        chart = alt.Chart(chart_data).mark_bar(cornerRadiusEnd=5).encode(
            x=alt.X("contribution:Q", title=f"Kontribusi SHAP ke indikasi phishing ({shap_unit})"),
            y=alt.Y("label:N", sort=chart_data["label"].tolist(), title=None,
                    axis=alt.Axis(labelLimit=270, labelFontSize=12)),
            color=alt.Color(
                "Arah:N",
                scale=alt.Scale(
                    domain=["Menaikkan indikasi phishing", "Menurunkan indikasi phishing"],
                    range=["#b45137", "#087f78"],
                ),
                legend=alt.Legend(title=None, orient="bottom"),
            ),
            tooltip=[alt.Tooltip("label:N", title="Faktor"),
                     alt.Tooltip("Nilai fitur:N"),
                     alt.Tooltip("contribution:Q", title="Kontribusi", format=".4f")],
        ).properties(height=max(185, 43 * len(records))).configure_view(strokeWidth=0)
        st.altair_chart(chart, width="stretch")
        st.caption(f"Ditampilkan lima kontribusi terbesar berdasarkan nilai absolut, dalam {shap_unit}. SHAP menjelaskan keputusan model; kontribusi fitur bukan bukti bahwa sebuah situs melakukan phishing.")

        for index, item in enumerate(records, start=1):
            direction = "menaikkan" if item["contribution"] > 0 else "menurunkan"
            fallback = (
                f"Nilai {item['label'].lower()} pada tautan ini adalah {display_feature_value(item['value'])}. "
                f"Fitur ini {direction} skor indikasi phishing dibandingkan nilai dasar model."
            )
            st.markdown(f"**{index}. {item['label']}** — {item['explanation'] or fallback}")
    else:
        st.info("Kontribusi fitur belum tersedia pada hasil ini. Tidak ada penjelasan yang dibuat-buat.")

    with st.expander("Detail pemeriksaan"):
        st.text("URL yang diproses")
        st.code(result["normalized_url"], language=None)
        st.write(f"Model: **{result['model_name']}** · Ambang klasifikasi: **{percent(result['threshold'])}**")
        st.write("Label 0 = phishing; label 1 = risiko lebih rendah. Label dihitung langsung dari skor dan ambang model yang tersimpan.")
        latency = result.get("inference_ms", result.get("latency_ms"))
        if latency is not None:
            st.caption(f"Waktu analisis pada proses ini: {number(latency, 2)} ms, termasuk ekstraksi fitur dan SHAP.")
        if result.get("explanation_base") is not None and result.get("explanation_output") is not None:
            st.caption(
                f"Nilai dasar SHAP: {number(result['explanation_base'], 4)}; "
                f"keluaran penjelasan: {number(result['explanation_output'], 4)} ({shap_unit}). "
                "Seluruh kontribusi, termasuk yang tidak ditampilkan, digunakan untuk pemeriksaan penjumlahan."
            )


def render_scan() -> None:
    left, right = st.columns([2.1, 1], gap="large")
    with left:
        st.markdown("## Periksa sebuah tautan")
        st.write("Tempel URL lengkap untuk melihat prediksi dan faktor yang memengaruhinya.")
        with st.form("url_form", clear_on_submit=False):
            url = st.text_input(
                "URL yang ingin diperiksa", placeholder="https://example.com/halaman?topik=belajar",
                key="url_input", help="Gunakan URL lengkap dengan http:// atau https://. Tautan hanya dibaca sebagai teks.",
            )
            remember = st.checkbox("Simpan nama host dan hasil selama sesi ini", value=False, key="remember")
            st.caption("URL yang dikirim akan diproses pada server aplikasi. Halaman tujuan tidak dibuka.")
            submitted = st.form_submit_button("Analisis URL", type="primary", width="stretch")
        if submitted:
            st.session_state.pop("analysis_result", None)
            try:
                with st.spinner("Menganalisis pola URL…"):
                    result = prediction_payload(get_engine().predict_url(url))
                st.session_state["analysis_result"] = result
                if remember:
                    history = list(st.session_state.get("scan_history", []))
                    history.insert(0, {
                        "Waktu": datetime.now().strftime("%H:%M:%S"),
                        "Hostname": result["hostname"],
                        "Hasil": "Indikasi phishing" if result["prediction"] == 0 else "Risiko lebih rendah",
                        "Skor": percent(result["score_phishing"]),
                    })
                    st.session_state["scan_history"] = history[:20]
            except ValueError as exc:
                st.error(f"Tidak dapat dianalisis. {exc}")
            except (ImportError, FileNotFoundError, OSError) as exc:
                st.error("Model belum bisa dimuat. Coba ulang beberapa saat lagi atau hubungi pengelola aplikasi.")
                with st.expander("Detail teknis"):
                    st.code(f"{type(exc).__name__}: {exc}", language=None)
            except Exception as exc:
                st.error("Pemeriksaan gagal. Skor tidak ditampilkan karena hasil model belum berhasil dihitung.")
                with st.expander("Detail teknis"):
                    st.code(f"{type(exc).__name__}: {exc}", language=None)
    with right:
        st.markdown(
            '<aside class="guide-card"><div class="eyebrow">CARA MEMBACA HASIL</div>'
            '<h3>Pola URL memberi petunjuk.</h3>'
            '<p>Model mempelajari contoh URL sah dan phishing, kemudian membandingkan karakteristik tautan yang kamu masukkan.</p>'
            '<div class="guide-step"><b>01</b><span>Masukkan tautan lengkap.</span></div>'
            '<div class="guide-step"><b>02</b><span>Baca prediksi dan skor model.</span></div>'
            '<div class="guide-step"><b>03</b><span>Lihat faktor yang memengaruhinya.</span></div>'
            '<p class="small-note">URL dikirim ke server aplikasi untuk dianalisis sebagai teks. Isi halaman, reputasi domain, DNS, dan WHOIS tidak diperiksa.</p></aside>',
            unsafe_allow_html=True,
        )
    if "analysis_result" in st.session_state:
        st.divider()
        render_result(st.session_state["analysis_result"])
    if st.session_state.get("scan_history"):
        with st.expander("Riwayat sesi"):
            st.caption("Maksimal 20 hasil. Hanya hostname yang disimpan dalam memori sesi; path dan token URL tidak dimasukkan ke riwayat.")
            st.dataframe(pd.DataFrame(st.session_state["scan_history"]), hide_index=True, width="stretch")
            if st.button("Hapus riwayat", key="clear_history"):
                st.session_state.pop("scan_history", None)
                st.rerun()


def render_evaluation(metadata: dict[str, Any]) -> None:
    st.markdown("## Hasil pengujian yang tercatat")
    st.write("Perbandingan metode berasal dari berkas evaluasi dalam paket ini. Nilai berikut tidak dihitung dari tautan yang baru kamu masukkan.")
    comparison = read_table("model_comparison.csv")
    if comparison.empty:
        st.info("Berkas perbandingan model belum tersedia dalam paket ini.")
        return
    available_splits = comparison["split"].dropna().astype(str).unique().tolist() if "split" in comparison else []
    if available_splits:
        preferred = next((s for s in ("test", "uji", "holdout", "validation", "validasi") if s in available_splits), available_splits[0])
        selected_split = st.selectbox("Bagian data", available_splits, index=available_splits.index(preferred), key="eval_split")
        selected = comparison.loc[comparison["split"].astype(str) == selected_split].copy()
    else:
        selected = comparison.copy()
    selected_model = str(metadata.get("active_model", ""))
    if "model" in selected and selected_model in selected["model"].astype(str).tolist():
        active = selected.loc[selected["model"].astype(str) == selected_model].iloc[0]
        c1, c2, c3, c4 = st.columns(4)
        for col, label, key, detail in (
            (c1, "Accuracy", "accuracy", "Seluruh prediksi yang benar"),
            (c2, "Recall phishing", "recall_phishing", "Phishing yang terdeteksi"),
            (c3, "F1 phishing", "f1_phishing", "Keseimbangan precision dan recall"),
            (c4, "False positive rate", "fpr", "URL sah yang salah ditandai"),
        ):
            with col:
                metric_card(label, percent(active.get(key)), detail)
        st.caption(f"Model aktif: {selected_model}. Jumlah URL pada evaluasi: {number(active.get('n'))}.")
    view_columns = [c for c in ("model", "n", "accuracy", "precision_phishing", "recall_phishing", "f1_phishing", "roc_auc", "fpr", "fnr", "inference_ms", "model_size_bytes") if c in selected]
    st.dataframe(table_display(selected[view_columns]), hide_index=True, width="stretch")
    st.caption("Precision, recall, dan F1 menggunakan phishing sebagai kelas positif. ROC-AUC mendekati 1 berarti pemeringkatan kelas lebih baik; bukan akurasi. AUC baseline biner tidak sama informasinya dengan AUC skor kontinu.")
    if "latency_type" in selected:
        st.caption("Waktu inferensi pada tabel adalah rata-rata prediksi batch per URL. Ekstraksi fitur dan penjelasan SHAP tidak termasuk dalam pengukuran tersebut.")
    if metadata.get("test_status"):
        st.info(str(metadata["test_status"]))
    if "model" in selected and all(col in selected for col in ("tn", "fp", "fn", "tp")):
        st.markdown("### Dari mana kesalahan model berasal?")
        available_models = selected["model"].astype(str).tolist()
        chosen = st.selectbox("Model untuk confusion matrix", available_models,
                              index=available_models.index(selected_model) if selected_model in available_models else 0)
        row = selected.loc[selected["model"].astype(str) == chosen].iloc[0]
        if row[["tn", "fp", "fn", "tp"]].notna().all():
            matrix = pd.DataFrame(
                [[int(row["tn"]), int(row["fp"])], [int(row["fn"]), int(row["tp"])]],
                index=["Sebenarnya sah", "Sebenarnya phishing"],
                columns=["Prediksi sah", "Prediksi phishing"],
            )
            st.dataframe(matrix, width="stretch")
            st.caption("False positive: URL sah disebut phishing. False negative: URL phishing mendapat prediksi risiko lebih rendah.")
        else:
            st.info("Jumlah confusion matrix belum tercatat untuk konfigurasi ini.")
    with st.expander("Arti metrik"):
        st.markdown("- **Accuracy:** bagian dari seluruh URL yang berhasil diklasifikasikan.\n- **Precision phishing:** dari semua prediksi phishing, bagian yang benar-benar berlabel phishing.\n- **Recall phishing:** dari semua URL berlabel phishing, bagian yang berhasil ditangkap.\n- **F1:** rata-rata harmonik precision dan recall.\n- **FPR:** bagian URL sah yang salah ditandai.\n- **FNR:** bagian URL phishing yang terlewat.")
    st.download_button("Unduh perbandingan model (CSV)", comparison.to_csv(index=False).encode("utf-8"), "model_comparison.csv", "text/csv", key="download_comparison")


def render_audit(metadata: dict[str, Any]) -> None:
    st.markdown("## Periksa lebih dari satu angka")
    st.write("Ringkasan di bawah membantu menilai kesalahan pada sumber data, bentuk URL, dan TLD yang berbeda.")
    external = read_json("external_probe.json")
    if external and isinstance(external.get("metrics"), dict):
        st.markdown("### Probe eksternal PhreshPhish")
        st.caption("Sampel convenience dari urutan awal split TEST resmi, disaring sebelum penilaian agar domain pengembangan tidak tumpang tindih. Hasil ini tidak mewakili seluruh benchmark resmi.")
        metrics = external["metrics"]
        c1, c2, c3, c4 = st.columns(4)
        for col, label, key in (
            (c1, "Accuracy probe", "accuracy"),
            (c2, "Recall phishing probe", "recall_phishing"),
            (c3, "F1 phishing probe", "f1_phishing"),
            (c4, "FPR probe", "fpr"),
        ):
            with col:
                metric_card(label, percent(metrics.get(key)))
        st.caption(f"{number(external.get('included_rows'))} URL dinilai · Model {external.get('model', '—')} · Ambang {percent(external.get('threshold'))}. Probe tidak digunakan untuk pelatihan atau pemilihan threshold.")
        with st.expander("Rincian metrik probe"):
            columns = [k for k in ("n", "accuracy", "precision_phishing", "recall_phishing", "f1_phishing", "roc_auc", "fpr", "fnr", "tn", "fp", "fn", "tp") if k in metrics]
            st.dataframe(table_display(pd.DataFrame([{k: metrics[k] for k in columns}])), hide_index=True, width="stretch")
    groups = read_table("subgroup_metrics.csv")
    if not groups.empty:
        st.markdown("### Kinerja per kelompok")
        st.dataframe(table_display(groups), hide_index=True, width="stretch")
    else:
        st.info("Laporan per kelompok belum tersedia.")
    tlds = read_table("tld_errors.csv")
    if not tlds.empty:
        st.markdown("### Kesalahan per TLD")
        st.caption("Kelompok yang kecil memberikan estimasi yang kurang stabil. Jumlah contoh ditampilkan bersama tingkat kesalahan.")
        if "n" in tlds:
            options = [0, 10, 30, 100]
            minimum = st.selectbox("Minimum jumlah URL per TLD", options, index=2, key="tld_minimum")
            tlds = tlds.loc[pd.to_numeric(tlds["n"], errors="coerce").fillna(0) >= minimum]
        st.dataframe(table_display(tlds), hide_index=True, width="stretch")
    cv = read_table("cross_validation.csv")
    if not cv.empty:
        st.markdown("### Validasi silang pada data training")
        st.caption("Domain yang sama harus tetap berada di satu fold. Tabel ini melaporkan hasil tiap fold, bukan menggabungkan ulang data uji akhir ke training.")
        st.dataframe(table_display(cv), hide_index=True, width="stretch")
        numeric_columns = [c for c in ("accuracy", "recall_phishing", "f1_phishing", "roc_auc") if c in cv]
        if "model" in cv and numeric_columns:
            summary = cv.groupby("model")[numeric_columns].agg(["mean", "std"])
            summary.columns = [f"{METRIC_LABELS.get(a, a)} ({'rata-rata' if b == 'mean' else 'simpangan baku'})" for a, b in summary.columns]
            st.dataframe(summary.round(4), width="stretch")
    diagnostics = read_table("diagnostic_cases.csv")
    if diagnostics.empty:
        diagnostics = read_table("diagnostic_urls.csv")
    if not diagnostics.empty:
        with st.expander("Pemeriksaan diagnostik dan batas interpretasinya"):
            st.caption("Daftar kasus ini berguna untuk menemukan kesalahan spesifik. Keberhasilan pada daftar ini tidak menggantikan evaluasi pada data yang terpisah.")
            # Avoid exposing tokens or turning URL examples into clickable links.
            safe_columns = [c for c in ("case", "name", "hostname", "expected", "expected_label", "prediction", "score_phishing", "threshold", "correct", "purpose", "scope") if c in diagnostics]
            st.dataframe(diagnostics[safe_columns] if safe_columns else diagnostics.drop(columns=[c for c in ("URL", "url") if c in diagnostics]), hide_index=True, width="stretch")
            st.caption("Kode label pada tabel diagnostik: 0 = indikasi phishing, 1 = risiko lebih rendah. Label harapan pada contoh buatan menunjukkan tujuan pengujian struktur URL, bukan verifikasi keamanan situs.")
    limitations = metadata.get("limitations", [])
    if limitations:
        st.markdown("### Batas hasil pengujian")
        if isinstance(limitations, str):
            st.write(limitations)
        else:
            for statement in limitations:
                st.markdown(f"- {statement}")


def render_method(metadata: dict[str, Any]) -> None:
    st.markdown("## Cara kerja PhishGuard")
    st.markdown("**Input → validasi → ekstraksi fitur → model → prediksi dan SHAP.**")
    st.write("Seluruh pemeriksaan menggunakan teks URL. Aplikasi tidak mengunduh halaman tujuan, tidak meminta DNS/WHOIS, dan tidak memakai API model AI eksternal.")
    c1, c2 = st.columns(2, gap="large")
    with c1:
        st.markdown("### Data dan model")
        rows = [
            ("Model aktif", metadata.get("active_model", "Lihat konfigurasi model")),
            ("Versi paket model", metadata.get("model_version", "—")),
            ("Jumlah fitur", metadata.get("feature_count", "—")),
            ("Data training", metadata.get("train_rows", "—")),
            ("Data validasi", metadata.get("validation_rows", "—")),
            ("Data uji", metadata.get("test_rows", "—")),
            ("Domain tumpang tindih antarbagian", metadata.get("domain_overlap_count", "Belum dicatat")),
        ]
        st.dataframe(pd.DataFrame(rows, columns=["Komponen", "Keterangan"]).astype(str), hide_index=True, width="stretch")
        sources = metadata.get("dataset_sources", [])
        if sources:
            st.markdown("**Sumber data:**")
            if isinstance(sources, str):
                st.write(sources)
            else:
                for source in sources:
                    if isinstance(source, dict):
                        st.write(source.get("name", "Dataset"))
                        if source.get("citation"):
                            st.caption(source["citation"])
                    else:
                        st.write(str(source))
    with c2:
        st.markdown("### Membaca penjelasan SHAP")
        st.write("SHAP menguraikan kontribusi fitur terhadap keluaran model. Batang ke kanan meningkatkan indikasi phishing; batang ke kiri menurunkannya. Besar kontribusi tidak membuktikan penyebab maupun niat pemilik situs.")
        st.markdown("### Privasi pemeriksaan")
        st.write("URL yang dikirim diproses pada server aplikasi. URL lengkap dan hasil pemeriksaan berada dalam memori sesi server. Kode aplikasi tidak menulis URL ke file, database, atau layanan analitik aplikasi. Riwayat bersifat opsional dan hanya menyimpan hostname serta hasil; tombol Hapus riwayat menghapus daftar riwayat, bukan hasil pemeriksaan yang sedang ditampilkan.")
        st.markdown("### Ruang lingkup")
        st.write("Prediksi berisiko rendah tidak menjamin keamanan. Serangan melalui layanan sah dan halaman yang disusupi dapat sulit dikenali dari teks URL saja.")
        st.caption("Representasi model mengabaikan skema HTTP/HTTPS, awalan www. pada hostname, dan #fragment. Aplikasi JavaScript yang memakai fragment berada di luar cakupan analisis ini; URL asli tetap ditampilkan.")
    methodology = metadata.get("methodology")
    if methodology:
        with st.expander("Catatan eksperimen"):
            if isinstance(methodology, (dict, list)):
                st.json(methodology)
            else:
                st.write(methodology)
    st.markdown("### Dokumen pendamping")
    st.write("Panduan penggunaan, laporan eksperimen, instrumen uji pengguna, dan formulir kontribusi tersedia dalam paket lengkap PhishGuard AOL yang terpisah dari demo online ini.")


def main() -> None:
    css_path = ROOT / "styles.css"
    if css_path.is_file():
        st.markdown("<style>" + css_path.read_text(encoding="utf-8") + "</style>", unsafe_allow_html=True)
    metadata = read_json("evaluation.json")
    st.markdown(
        '<div class="brand-row"><span class="brand-mark">P</span><span class="brand-name">PhishGuard</span><span class="brand-tag">URL INTELLIGENCE</span></div>'
        '<div class="hero"><div class="eyebrow">AI UNTUK MEMBACA POLA TAUTAN</div>'
        '<h1>Kenali risiko sebelum<br>membuka tautan.</h1>'
        '<p>Analisis teks URL, prediksi machine learning, dan penjelasan yang bisa dibaca.</p></div>',
        unsafe_allow_html=True,
    )
    scan, evaluation, audit, method = st.tabs(["Analisis URL", "Perbandingan model", "Audit pengujian", "Metode & privasi"])
    with scan:
        render_scan()
    with evaluation:
        render_evaluation(metadata)
    with audit:
        render_audit(metadata)
    with method:
        render_method(metadata)
    st.markdown('<div class="footer">PHISHGUARD · Proyek Artificial Intelligence · Kelompok 15</div>', unsafe_allow_html=True)


main()
