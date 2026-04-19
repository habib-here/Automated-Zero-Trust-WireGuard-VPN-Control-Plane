"""
E2E UI tests for dashboard layout, navigation, and design compliance.

Tests:
- Shell layout (sidebar, topbar, content area)
- Overview page rendering and statistics
- Navigation between pages
- Design system compliance (colors, fonts)
"""

import pytest


class TestShellLayout:
    """Tests for the dashboard shell layout."""

    @pytest.mark.e2e
    async def test_sidebar_visible(self, logged_in_page):
        """Sidebar (.sb) is visible on dashboard."""
        page = logged_in_page

        sidebar = page.locator(".sb")
        assert await sidebar.is_visible()

    @pytest.mark.e2e
    async def test_topbar_visible(self, logged_in_page):
        """Topbar (.tb) is visible on dashboard."""
        page = logged_in_page

        topbar = page.locator(".tb")
        assert await topbar.is_visible()

    @pytest.mark.e2e
    async def test_breadcrumb_shows_overview(self, logged_in_page):
        """Breadcrumb shows 'overview' on dashboard load."""
        page = logged_in_page

        breadcrumb = page.locator("#tb-cur-page")
        assert await breadcrumb.text_content() == "overview"

    @pytest.mark.e2e
    async def test_sidebar_nav_items(self, logged_in_page):
        """All 4 nav items visible with correct text."""
        page = logged_in_page

        nav_items = page.locator(".sb-item")
        count = await nav_items.count()
        assert count == 4

        # Check nav item texts
        texts = []
        for i in range(count):
            text = await nav_items.nth(i).text_content()
            texts.append(text.strip().split()[0])  # Get first word

        assert "Overview" in texts
        assert "Peers" in texts
        assert "WireGuard" in texts
        assert "Audit" in texts

    @pytest.mark.e2e
    async def test_overview_nav_active_class(self, logged_in_page):
        """Overview nav item has 'on' class on page load."""
        page = logged_in_page

        overview_item = page.locator('[data-page="overview"]')
        await overview_item.wait_for(state="visible", timeout=5000)

        # Check for 'on' class
        classes = await overview_item.get_attribute("class")
        assert "on" in classes

    @pytest.mark.e2e
    async def test_global_search_visible(self, logged_in_page):
        """Global search input (#tb-search) is visible in topbar."""
        page = logged_in_page

        search_input = page.locator("#tb-search")
        assert await search_input.is_visible()


class TestOverviewPage:
    """Tests for overview page content and layout."""

    @pytest.mark.e2e
    async def test_stat_grid_renders(self, logged_in_page):
        """Overview page renders stat grid with 4 stats."""
        page = logged_in_page

        # Overview should be rendered by default
        stat_grid = page.locator(".stat-grid")
        await stat_grid.wait_for(state="visible", timeout=5000)

        # Should have 4 stat cards
        stats = page.locator(".stat")
        count = await stats.count()
        assert count == 4

    @pytest.mark.e2e
    async def test_stat_labels(self, logged_in_page):
        """Stat cards show correct labels."""
        page = logged_in_page

        # Wait for page-content to render
        await page.wait_for_selector(".pg-title", timeout=5000)

        # Get all stat label texts
        stat_labels = page.locator(".stat-lbl")

        labels_text = []
        count = await stat_labels.count()
        for i in range(count):
            text = await stat_labels.nth(i).text_content()
            labels_text.append(text.strip())

        assert "Active Peers" in labels_text
        assert "Total Peers" in labels_text
        assert "Available IPs" in labels_text
        assert "Audit Chain" in labels_text

    @pytest.mark.e2e
    async def test_recent_events_panel(self, logged_in_page):
        """Overview page shows 'Recent Events' panel."""
        page = logged_in_page

        # Get page content text to find panel
        recent_events = page.locator("text='Recent Events'")
        await recent_events.wait_for(state="visible", timeout=5000)

    @pytest.mark.e2e
    async def test_interface_status_panel(self, logged_in_page):
        """Overview page shows 'Interface Status' panel."""
        page = logged_in_page

        # Get page content text to find panel
        interface_status = page.locator("text='Interface Status'")
        await interface_status.wait_for(state="visible", timeout=5000)

    @pytest.mark.e2e
    async def test_add_peer_button(self, logged_in_page):
        """Add Peer button is visible and clickable on overview."""
        page = logged_in_page

        add_peer_btn = page.locator("text='+ Add Peer'").first
        assert await add_peer_btn.is_visible()


class TestNavigation:
    """Tests for page navigation via sidebar."""

    @pytest.mark.e2e
    async def test_navigate_to_peers(self, logged_in_page):
        """Clicking Peers nav item navigates to peers page."""
        page = logged_in_page

        # Click Peers nav item
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Wait for page-title "Peers" to render
        page_title = page.locator(".pg-title")
        await page_title.wait_for(state="visible", timeout=5000)

        assert await page_title.text_content() == "Peers"

        # Breadcrumb should update to 'peers'
        breadcrumb = page.locator("#tb-cur-page")
        assert await breadcrumb.text_content() == "peers"

    @pytest.mark.e2e
    async def test_navigate_to_wireguard(self, logged_in_page):
        """Clicking WireGuard nav item navigates to WireGuard page."""
        page = logged_in_page

        # Click WireGuard nav item
        wg_item = page.locator('[data-page="wireguard"]')
        await wg_item.click()

        # Wait for page-title "WireGuard"
        page_title = page.locator(".pg-title")
        await page_title.wait_for(state="visible", timeout=5000)

        assert await page_title.text_content() == "WireGuard"

    @pytest.mark.e2e
    async def test_navigate_to_audit(self, logged_in_page):
        """Clicking Audit nav item navigates to audit page."""
        page = logged_in_page

        # Click Audit nav item
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        # Wait for page-title "Audit Logs"
        page_title = page.locator(".pg-title")
        await page_title.wait_for(state="visible", timeout=5000)

        assert await page_title.text_content() == "Audit Logs"

    @pytest.mark.e2e
    async def test_navigate_back_to_overview(self, logged_in_page):
        """Navigating to another page then back to overview works."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()
        await page.wait_for_selector(".pg-title", timeout=5000)

        # Navigate back to overview
        overview_item = page.locator('[data-page="overview"]')
        await overview_item.click()

        # Check page title
        page_title = page.locator(".pg-title")
        await page_title.wait_for(state="visible", timeout=5000)

        assert await page_title.text_content() == "Overview"

    @pytest.mark.e2e
    async def test_active_nav_item_updates(self, logged_in_page):
        """Active nav item 'on' class updates when navigating."""
        page = logged_in_page

        # Initially, overview should be active
        overview_item = page.locator('[data-page="overview"]')
        classes = await overview_item.get_attribute("class")
        assert "on" in classes

        # Click peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()
        await page.wait_for_selector(".pg-title", timeout=5000)

        # Peers should be active, overview should not
        overview_classes = await overview_item.get_attribute("class")
        assert "on" not in overview_classes

        peers_classes = await peers_item.get_attribute("class")
        assert "on" in peers_classes


class TestDesignCompliance:
    """Tests for design system compliance (colors, fonts, spacing)."""

    @pytest.mark.e2e
    async def test_font_family(self, logged_in_page):
        """Body uses JetBrains Mono font."""
        page = logged_in_page

        body = page.locator("body")
        computed_font = await body.evaluate(
            "el => window.getComputedStyle(el).fontFamily"
        )

        # JetBrains Mono should be in the font stack
        assert "JetBrains Mono" in computed_font or "monospace" in computed_font.lower()

    @pytest.mark.e2e
    async def test_background_color(self, logged_in_page):
        """Body background color matches design (#080b0e)."""
        page = logged_in_page

        body = page.locator("body")
        bg_color = await body.evaluate(
            "el => window.getComputedStyle(el).backgroundColor"
        )

        # Should be rgb(8, 11, 14) or similar dark color
        assert "rgb(8, 11, 14)" in bg_color or "8, 11, 14" in bg_color

    @pytest.mark.e2e
    async def test_sidebar_background(self, logged_in_page):
        """Sidebar background color matches design (#0c1014)."""
        page = logged_in_page

        sidebar = page.locator(".sb")
        bg_color = await sidebar.evaluate(
            "el => window.getComputedStyle(el).backgroundColor"
        )

        # Should be rgb(12, 16, 20) or similar
        assert "rgb(12, 16, 20)" in bg_color or "12, 16, 20" in bg_color

    @pytest.mark.e2e
    async def test_topbar_height(self, logged_in_page):
        """Topbar has height of approximately 44px."""
        page = logged_in_page

        topbar = page.locator(".tb")
        height = await topbar.evaluate("el => el.offsetHeight")

        # Should be 44px (allow small variance)
        assert 40 <= height <= 48, f"Topbar height is {height}px, expected ~44px"
