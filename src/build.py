"""Baut ../index.html aus app.html, style.css, app.js und logo.jpg."""
import base64, pathlib
d = pathlib.Path(__file__).parent
logo = "data:image/jpeg;base64," + base64.b64encode((d / "logo.jpg").read_bytes()).decode()
html = (d / "app.html").read_text(encoding="utf-8")
html = html.replace("/*__CSS__*/", (d / "style.css").read_text(encoding="utf-8"))
html = html.replace("/*__JS__*/", (d / "app.js").read_text(encoding="utf-8"))
html = html.replace("__LOGO__", logo)
(d.parent / "index.html").write_text(html, encoding="utf-8")
