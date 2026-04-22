"""
E2E UI tests for authentication flows (login/logout).

Tests:
- Login page rendering and visibility
- Error handling (wrong credentials, empty fields)
- Successful login transitions to dashboard
- Logout returns to login screen
- User info displays correctly in UI
"""

import os
import pytest

# Read from env so CI can inject the password without hardcoding it in source
_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", _ADMIN_PASSWORD)


class TestLoginPage:
    """Tests for login page rendering and initial state."""

    @pytest.mark.e2e
    async def test_login_page_loads(self, page):
        """Login screen is visible on page load, dashboard hidden."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Login screen should be visible
        login_screen = page.locator("#login-screen")
        await login_screen.wait_for(state="visible", timeout=5000)
        assert await login_screen.is_visible()

        # Dashboard should be hidden
        dashboard_screen = page.locator("#dashboard-screen")
        assert not await dashboard_screen.is_visible()

    @pytest.mark.e2e
    async def test_login_box_visible(self, page):
        """Login box centered card is visible on login page."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        login_box = page.locator(".login-box")
        assert await login_box.is_visible()

    @pytest.mark.e2e
    async def test_login_brand_text(self, page):
        """Brand text displays 'WireGuard Control Plane' and subtitle."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        brand_name = page.locator(".login-brand-name")
        brand_sub = page.locator(".login-brand-sub")

        assert await brand_name.text_content() == "WireGuard Control Plane"
        assert await brand_sub.text_content() == "Zero-Trust VPN Management"

    @pytest.mark.e2e
    async def test_step1_visible_step2_hidden(self, page):
        """Step 1 (credentials) visible, Step 2 (MFA) hidden on load."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        step1 = page.locator("#login-step1")
        step2 = page.locator("#login-step2")

        assert await step1.is_visible()
        assert not await step2.is_visible()

    @pytest.mark.e2e
    async def test_wrong_password_shows_error(self, page):
        """Wrong password shows error message."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Fill form with wrong password
        await page.fill("#login-username", "admin")
        await page.fill("#login-password", "WrongPassword123")

        # Click Sign In
        await page.click("#login-btn")

        # Wait for error to appear
        error_el = page.locator("#login-error")
        await error_el.wait_for(state="visible", timeout=5000)

        error_text = await error_el.text_content()
        assert "Login failed" in error_text or "invalid" in error_text.lower()

    @pytest.mark.e2e
    async def test_wrong_username_shows_error(self, page):
        """Wrong username shows error message."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Fill form with wrong username
        await page.fill("#login-username", "nonexistent_user")
        await page.fill("#login-password", _ADMIN_PASSWORD)

        # Click Sign In
        await page.click("#login-btn")

        # Wait for error to appear
        error_el = page.locator("#login-error")
        await error_el.wait_for(state="visible", timeout=5000)

        error_text = await error_el.text_content()
        assert "Login failed" in error_text or "invalid" in error_text.lower()

    @pytest.mark.e2e
    async def test_empty_fields_shows_error(self, page):
        """Clicking Sign In with empty fields shows error."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Leave fields empty, click Sign In
        await page.click("#login-btn")

        # Wait for error
        error_el = page.locator("#login-error")
        await error_el.wait_for(state="visible", timeout=5000)

        error_text = await error_el.text_content()
        assert "username" in error_text.lower() and "password" in error_text.lower()

    @pytest.mark.e2e
    async def test_valid_login_shows_dashboard(self, page):
        """Valid credentials transition to dashboard."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Fill valid credentials
        await page.fill("#login-username", "admin")
        await page.fill("#login-password", _ADMIN_PASSWORD)

        # Click Sign In
        await page.click("#login-btn")

        # Wait for dashboard to appear
        dashboard_screen = page.locator("#dashboard-screen:not(.d-none)")
        await dashboard_screen.wait_for(state="visible", timeout=5000)

        login_screen = page.locator("#login-screen")
        assert not await login_screen.is_visible()

    @pytest.mark.e2e
    async def test_enter_key_submits_login(self, page):
        """Pressing Enter on password field submits login."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Fill credentials
        await page.fill("#login-username", "admin")
        password_field = page.locator("#login-password")
        await password_field.fill(_ADMIN_PASSWORD)

        # Press Enter on password field
        await password_field.press("Enter")

        # Wait for dashboard
        dashboard_screen = page.locator("#dashboard-screen:not(.d-none)")
        await dashboard_screen.wait_for(state="visible", timeout=5000)

    @pytest.mark.e2e
    async def test_login_button_disabled_during_request(self, page):
        """Login button becomes disabled/shows loading state during request."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Fill form
        await page.fill("#login-username", "admin")
        await page.fill("#login-password", _ADMIN_PASSWORD)

        login_btn = page.locator("#login-btn")

        # Check that button text changes when clicked
        await page.click("#login-btn")

        # Check button state changed briefly
        button_text = await login_btn.text_content()
        assert "Signing in" in button_text

        # Wait for button to return to normal (after successful login)
        # The button will be disabled during request
        await page.wait_for_selector("#dashboard-screen:not(.d-none)", timeout=5000)

    @pytest.mark.e2e
    async def test_dashboard_shows_username(self, page):
        """After login, admin username displays in dashboard."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Login
        await page.fill("#login-username", "admin")
        await page.fill("#login-password", _ADMIN_PASSWORD)
        await page.click("#login-btn")

        # Wait for dashboard
        await page.wait_for_selector("#dashboard-screen:not(.d-none)", timeout=5000)

        # Check username in sidebar and topbar
        sb_username = page.locator("#sb-user")
        tb_username = page.locator("#tb-username")

        assert await sb_username.text_content() == "admin"
        assert await tb_username.text_content() == "admin"

    @pytest.mark.e2e
    async def test_dashboard_shows_role(self, page):
        """After login, user role displays in dashboard topbar."""
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        # Login
        await page.fill("#login-username", "admin")
        await page.fill("#login-password", _ADMIN_PASSWORD)
        await page.click("#login-btn")

        # Wait for dashboard
        await page.wait_for_selector("#dashboard-screen:not(.d-none)", timeout=5000)

        # Check role badge
        role_el = page.locator("#tb-role")
        await role_el.wait_for(state="visible", timeout=5000)

        role_text = await role_el.text_content()
        assert role_text in ["admin", "super_admin", "viewer"]


class TestLogout:
    """Tests for logout flow."""

    @pytest.mark.e2e
    async def test_logout_returns_to_login(self, logged_in_page):
        """Clicking logout button returns to login screen."""
        page = logged_in_page

        # Find and click logout button
        logout_btn = page.locator("button:has-text('logout')")
        await logout_btn.click()

        # Wait for login screen to appear
        login_screen = page.locator("#login-screen:not(.d-none)")
        await login_screen.wait_for(state="visible", timeout=5000)

        # Dashboard should be hidden
        dashboard_screen = page.locator("#dashboard-screen")
        assert not await dashboard_screen.is_visible()

    @pytest.mark.e2e
    async def test_post_logout_tokens_cleared(self, logged_in_page):
        """After logout, navigating to / shows login screen (tokens cleared)."""
        page = logged_in_page

        # Logout
        logout_btn = page.locator("button:has-text('logout')")
        await logout_btn.click()

        # Wait for login screen
        await page.wait_for_selector("#login-screen:not(.d-none)", timeout=5000)

        # Navigate to root — should still be on login
        await page.goto("http://localhost:8000/")
        await page.wait_for_load_state("networkidle")

        login_screen = page.locator("#login-screen")
        assert await login_screen.is_visible()

        # Check that username field is empty (form reset)
        username_field = page.locator("#login-username")
        assert await username_field.input_value() == ""
