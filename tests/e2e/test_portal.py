"""The portal in a real browser, signing in through Keycloak."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest
from lsk_client import Platform
from playwright.async_api import Browser, Page, async_playwright, expect

PORTAL = os.environ.get("LSK_TEST_PORTAL_URL", "http://127.0.0.1:8080")
SHOTS = Path(os.environ["LSK_SCREENSHOT_DIR"]) if "LSK_SCREENSHOT_DIR" in os.environ else None
SignIn = Callable[[str], Awaitable[Page]]


@pytest.fixture
async def browser() -> AsyncIterator[Browser]:
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(executable_path=os.environ.get("LSK_CHROMIUM"))
        yield browser
        await browser.close()


@pytest.fixture
async def sign_in(browser: Browser, platform: Platform) -> SignIn:
    async def go(username: str) -> Page:
        page = await (await browser.new_context(viewport={"width": 1360, "height": 900})).new_page()
        await page.goto(PORTAL)
        await page.fill("#username", username)
        await page.fill("#password", platform.env["KC_DEMO_USER_PASSWORD"])
        await page.click("#kc-login")
        await page.wait_for_selector("nav button")
        return page

    return go


async def names(page: Page) -> list[str]:
    return await page.locator("nav button").all_inner_texts()


async def test_every_page_loads_for_platform_staff(sign_in: SignIn) -> None:
    page = await sign_in("sam")
    for name in await names(page):
        await page.locator("nav button", has_text=name).click()
        await page.wait_for_load_state("networkidle")
        await expect(page.locator(".panel h2").first).to_be_visible()
        await expect(page.get_by_text("Loading…")).to_have_count(0)
        assert await page.locator("[role=alert]").all_inner_texts() == [], name
        if SHOTS:
            await page.screenshot(path=SHOTS / f"{name.lower()}.png", full_page=True)


async def test_tenant_staff_see_only_their_tenant(sign_in: SignIn) -> None:
    page = await sign_in("dana")
    pages = await names(page)
    assert "Incidents" not in pages
    assert "Approvals" in pages
    await page.locator("nav button", has_text="Evidence").click()
    await page.wait_for_load_state("networkidle")
    text = await page.inner_text("main")
    assert "acme-health" in text
    assert "globex-bank" not in text


async def test_approver_decides_in_the_portal(sign_in: SignIn, platform: Platform) -> None:
    arguments = {"order_id": "ORD-1002", "amount_usd": 0.01, "reason": "portal test"}
    agent = platform.app("support-agent")
    asked = await platform.tool(agent, "orders.issue_refund", arguments, key="portal")
    page = await sign_in("dana")
    await page.locator("nav button", has_text="Approvals").click()
    card = page.locator(".approval", has_text="portal test")
    await expect(card).to_contain_text("0.01")
    await card.get_by_role("button", name="Approve").click()
    await expect(card).to_have_count(0)
    record = platform.call("GET", "approval", f"/v1/approvals/{asked['approval_id']}", platform.user("dana")).json()
    assert (record["status"], record["decided_by"]) == ("approved", "dana")


async def test_reload_requires_no_password_but_tokens_are_not_stored(sign_in: SignIn) -> None:
    page = await sign_in("grace")
    stored = await page.evaluate("JSON.stringify([Object.values(localStorage), Object.values(sessionStorage)])")
    assert "access_token" not in stored
    await page.reload()
    await page.wait_for_selector("nav button")
