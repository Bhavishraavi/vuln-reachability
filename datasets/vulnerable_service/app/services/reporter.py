import jinja2


def render_html(template_src: str, context: dict) -> str:
    """Render HTML template without autoescaping (XSS risk)."""
    tmpl = jinja2.Template(template_src)
    return tmpl.render(**context)
