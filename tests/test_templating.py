import asyncio
from pathlib import Path

import pytest
from jinja2 import BaseLoader as JinjaBaseLoader
from jinja2 import Template as JinjaTemplate
from jinja2 import TemplateNotFound as JinjaTemplateNotFound
from jinja2.exceptions import SecurityError, UndefinedError

from flasgo import (
    BaseLoader,
    Flasgo,
    JinjaTemplates,
    Response,
    Template,
    TemplateNotFound,
    create_template_environment,
    render_template,
)
from flasgo.templating import SecureTemplateLoader


def test_template_exports_match_jinja2_types() -> None:
    assert BaseLoader is JinjaBaseLoader
    assert Template is JinjaTemplate
    assert TemplateNotFound is JinjaTemplateNotFound


def test_render_template_autoescapes_html(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "hello.html").write_text("Hello {{ name }}", encoding="utf-8")

    rendered = render_template("hello.html", template_dirs=template_dir, context={"name": "<script>alert(1)</script>"})

    assert rendered == "Hello &lt;script&gt;alert(1)&lt;/script&gt;"


def test_loader_blocks_path_traversal(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "safe.html").write_text("safe", encoding="utf-8")
    (tmp_path / "secret.html").write_text("secret", encoding="utf-8")

    templates = JinjaTemplates(template_dir)

    with pytest.raises(TemplateNotFound):
        templates.get_template("../secret.html")


def test_loader_blocks_symlink_escape(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    secret_dir = tmp_path / "outside"
    secret_dir.mkdir()
    (secret_dir / "secret.html").write_text("secret", encoding="utf-8")
    (template_dir / "alias.html").symlink_to(secret_dir / "secret.html")

    templates = JinjaTemplates(template_dir)

    with pytest.raises(TemplateNotFound):
        templates.get_template("alias.html")


def test_loader_rejects_oversized_templates(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "large.html").write_text("x" * 64, encoding="utf-8")

    loader = SecureTemplateLoader(template_dir, max_template_bytes=32)

    with pytest.raises(TemplateNotFound):
        loader.get_source(None, "large.html")


def test_environment_raises_on_undefined_variables(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "undefined.html").write_text("{{ missing_value }}", encoding="utf-8")

    templates = JinjaTemplates(template_dir)

    with pytest.raises(UndefinedError):
        templates.render("undefined.html")


def test_environment_sandbox_blocks_unsafe_attribute_access(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "unsafe.html").write_text("{{ ''.__class__ }}", encoding="utf-8")

    environment = create_template_environment(template_dir)
    template = environment.get_template("unsafe.html")

    with pytest.raises(SecurityError):
        template.render()


def test_environment_registers_custom_template_tests(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "custom-test.html").write_text("{{ user is admin }}", encoding="utf-8")

    environment = create_template_environment(template_dir, tests={"admin": lambda value: value == "alice"})
    template = environment.get_template("custom-test.html")

    assert template.render(user="alice") == "True"
    assert template.render(user="bob") == "False"


def test_loader_is_a_jinja_base_loader(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()

    loader = SecureTemplateLoader(template_dir)

    assert isinstance(loader, JinjaBaseLoader)


def test_response_template_renders_html_response(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "page.html").write_text("<h1>{{ title }}</h1>", encoding="utf-8")

    response = Response.template("page.html", template_dirs=template_dir, context={"title": "Dashboard"})

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.body == b"<h1>Dashboard</h1>"


def test_flasgo_render_template_uses_configured_environment(tmp_path: Path) -> None:
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (template_dir / "layout.html").write_text("Hello {{ user }}", encoding="utf-8")

    app = Flasgo(settings={"CSRF_ENABLED": False})
    templates = app.configure_templates(template_dir)

    assert isinstance(templates, JinjaTemplates)
    assert app.render_template("layout.html", {"user": "alice"}) == "Hello alice"


def test_async_templates_render_from_async_handlers(tmp_path: Path) -> None:
    (tmp_path / "greet.html").write_text("Hello {{ name }}", encoding="utf-8")
    app = Flasgo()
    app.configure_templates(tmp_path, enable_async=True)

    @app.get("/async")
    async def async_page() -> str:
        return await app.render_template_async("greet.html", {"name": "<b>"})

    @app.get("/sync")
    def sync_page() -> str:
        return app.render_template("greet.html", {"name": "x"})

    client = app.test_client()
    assert client.get("/async").text == "Hello &lt;b&gt;"
    # Sync handlers run in a worker thread, where no event loop is running, so the synchronous helper works.
    assert client.get("/sync").text == "Hello x"

    async def render_inside_loop() -> None:
        with pytest.raises(RuntimeError, match="enable_async=True"):
            app.render_template("greet.html", {"name": "x"})

    asyncio.run(render_inside_loop())


def test_sync_render_of_async_templates_works_outside_an_event_loop(tmp_path: Path) -> None:
    """Scripts and the module-level render_template(enable_async=True) helper have no running loop."""
    (tmp_path / "greet.html").write_text("Hello {{ name }}", encoding="utf-8")
    app = Flasgo()
    app.configure_templates(tmp_path, enable_async=True)

    assert app.render_template("greet.html", {"name": "<b>"}) == "Hello &lt;b&gt;"
    assert render_template("greet.html", template_dirs=tmp_path, context={"name": "x"}, enable_async=True) == "Hello x"
