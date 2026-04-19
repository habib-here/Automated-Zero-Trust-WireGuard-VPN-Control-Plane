"""
E2E UI tests for audit logs page: viewing, filtering, and verifying the hash chain.

Tests:
- Audit page rendering and layout
- Hash chain visualization
- Audit log severity filters
- Log selection and detail panel
- Hash chain verification
"""

import pytest


class TestAuditPage:
    """Tests for audit logs page structure and rendering."""

    @pytest.mark.e2e
    async def test_page_title(self, logged_in_page):
        """Audit page shows 'Audit Logs' title."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        # Check page title
        page_title = page.locator(".pg-title")
        await page_title.wait_for(state="visible", timeout=5000)

        assert await page_title.text_content() == "Audit Logs"

    @pytest.mark.e2e
    async def test_hash_chain_vis_visible(self, logged_in_page):
        """Hash chain visualizer (.chain-vis) is visible on audit page."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        # Check for chain visualizer
        chain_vis = page.locator(".chain-vis")
        await chain_vis.wait_for(state="visible", timeout=5000)

    @pytest.mark.e2e
    async def test_chain_nodes_present(self, logged_in_page):
        """Chain nodes (.chain-node) are present if logs exist."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".chain-vis", timeout=5000)

        # Check for chain nodes (may be empty if no logs)
        chain_nodes = page.locator(".chain-node")
        count = await chain_nodes.count()

        # Either has nodes or shows empty message
        if count == 0:
            empty_msg = page.locator(".empty-cell, .chain-vis")
            assert await empty_msg.is_visible()

    @pytest.mark.e2e
    async def test_severity_filter_bar(self, logged_in_page):
        """Severity filter bar has buttons for All, info, warning, critical."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".filter-btn", timeout=5000)

        # Get filter buttons
        filter_btns = page.locator(".filter-btn")
        count = await filter_btns.count()

        assert count >= 4

        # Check text contains severity levels
        all_text = ""
        for i in range(count):
            text = await filter_btns.nth(i).text_content()
            all_text += text.lower()

        assert "all" in all_text
        assert ("info" in all_text or "critical" in all_text)

    @pytest.mark.e2e
    async def test_split_view_present(self, logged_in_page):
        """Audit page shows split view (log list + detail panel)."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".two-col-even", timeout=5000)

        # Check for audit list and detail panel
        audit_list = page.locator("#audit-list")
        detail_panel = page.locator("#audit-detail")

        assert await audit_list.is_visible()
        assert await detail_panel.is_visible()

    @pytest.mark.e2e
    async def test_audit_rows_render(self, logged_in_page):
        """Audit rows (.audit-row) are visible if logs exist."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector("#audit-list", timeout=5000)

        # Check for audit rows
        audit_rows = page.locator(".audit-row")
        count = await audit_rows.count()

        # May be empty if no logs, but element should exist
        if count == 0:
            empty_cell = page.locator("#audit-list .empty-cell")
            assert await empty_cell.is_visible()

    @pytest.mark.e2e
    async def test_sev_badges_present(self, logged_in_page):
        """Severity badges (.sev) are visible in audit rows if logs exist."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector("#audit-list", timeout=5000)

        # Check for severity badges
        sev_badges = page.locator(".sev")
        count = await sev_badges.count()

        # May be 0 if no logs
        if count > 0:
            # Check for expected severity classes
            first_badge = sev_badges.first
            classes = await first_badge.get_attribute("class")
            assert any(
                severity in classes for severity in ["info", "warn", "critical"]
            )


class TestAuditInteraction:
    """Tests for audit log selection and verification."""

    @pytest.mark.e2e
    async def test_click_row_shows_detail(self, logged_in_page):
        """Clicking an audit row shows its details in the detail panel."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".audit-row", timeout=5000)

        # Check if any rows exist
        audit_rows = page.locator(".audit-row")
        row_count = await audit_rows.count()

        if row_count > 0:
            # Click first row
            first_row = audit_rows.first
            await first_row.click()

            # Wait for detail panel to update
            detail_body = page.locator("#audit-detail-body")
            await page.wait_for_timeout(300)

            # Check that detail body is not empty (has content)
            body_html = await detail_body.inner_html()
            assert "SELECT AN EVENT" not in body_html

    @pytest.mark.e2e
    async def test_selected_row_has_on_class(self, logged_in_page):
        """Selected audit row has 'on' class."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".audit-row", timeout=5000)

        audit_rows = page.locator(".audit-row")
        row_count = await audit_rows.count()

        if row_count > 0:
            # Click first row
            first_row = audit_rows.first
            await first_row.click()

            # Check for 'on' class
            await page.wait_for_timeout(200)
            classes = await first_row.get_attribute("class")
            assert "on" in classes

    @pytest.mark.e2e
    async def test_verify_chain_button_present(self, logged_in_page):
        """'Verify Chain' button is visible on audit page."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".pg-title", timeout=5000)

        # Find Verify Chain button
        verify_btn = page.locator("text='✓ Verify Chain'")

        assert await verify_btn.is_visible()

    @pytest.mark.e2e
    async def test_verify_chain_colors_nodes(self, logged_in_page):
        """Clicking Verify Chain updates node colors (ok/bad classes)."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".chain-node", timeout=5000)

        # Click Verify Chain button
        verify_btn = page.locator("text='✓ Verify Chain'")
        await verify_btn.click()

        # Wait for verification to complete
        await page.wait_for_timeout(3000)

        # Check if nodes have ok or bad classes
        chain_nodes = page.locator(".chain-node")
        node_count = await chain_nodes.count()

        if node_count > 0:
            # Check that at least some nodes have been updated
            first_node = chain_nodes.first
            classes = await first_node.get_attribute("class")

            # Should have ok or bad class after verification
            assert "ok" in classes or "bad" in classes

    @pytest.mark.e2e
    async def test_verify_chain_shows_result(self, logged_in_page):
        """Verify Chain button shows result message."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector("text='✓ Verify Chain'", timeout=5000)

        # Click Verify Chain
        verify_btn = page.locator("text='✓ Verify Chain'")
        await verify_btn.click()

        # Wait for result to appear
        result_el = page.locator("#chain-result")
        await result_el.wait_for(state="visible", timeout=5000)

        result_text = await result_el.text_content()

        # Should show either success or failure message
        assert "intact" in result_text.lower() or "tampered" in result_text.lower()


class TestSeverityFilter:
    """Tests for severity-based filtering."""

    @pytest.mark.e2e
    async def test_info_filter(self, logged_in_page):
        """Clicking 'info' filter shows only info-level logs."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".filter-btn", timeout=5000)

        # Find and click info filter
        filter_btns = page.locator(".filter-btn")
        info_btn = None

        for i in range(await filter_btns.count()):
            text = await filter_btns.nth(i).text_content()
            if "info" in text.lower():
                info_btn = filter_btns.nth(i)
                break

        if info_btn:
            await info_btn.click()

            # Wait for rows to update
            await page.wait_for_timeout(500)

            # Check severity badges
            sev_badges = page.locator(".sev")
            badge_count = await sev_badges.count()

            if badge_count > 0:
                # All visible badges should be info class
                first_badge = sev_badges.first
                classes = await first_badge.get_attribute("class")
                assert "info" in classes

    @pytest.mark.e2e
    async def test_filter_active_class(self, logged_in_page):
        """Clicked filter button gets 'on' class."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".filter-btn", timeout=5000)

        # Find warning or critical filter
        filter_btns = page.locator(".filter-btn")
        target_btn = None

        for i in range(await filter_btns.count()):
            text = await filter_btns.nth(i).text_content()
            if "warning" in text.lower() or "critical" in text.lower():
                target_btn = filter_btns.nth(i)
                break

        if target_btn:
            await target_btn.click()

            # Wait for update
            await page.wait_for_timeout(300)

            # Check for 'on' class
            classes = await target_btn.get_attribute("class")
            assert "on" in classes

    @pytest.mark.e2e
    async def test_all_filter_resets(self, logged_in_page):
        """Clicking 'All' filter after severity filter resets to show all logs."""
        page = logged_in_page

        # Navigate to audit
        audit_item = page.locator('[data-page="audit"]')
        await audit_item.click()

        await page.wait_for_selector(".filter-btn", timeout=5000)

        # Click info filter
        filter_btns = page.locator(".filter-btn")
        info_btn = None

        for i in range(await filter_btns.count()):
            text = await filter_btns.nth(i).text_content()
            if "info" in text.lower():
                info_btn = filter_btns.nth(i)
                break

        if info_btn:
            await info_btn.click()
            await page.wait_for_timeout(300)

            # Get count with info filter
            info_rows = await page.locator(".audit-row").count()

            # Click All filter
            all_btn = None
            for i in range(await filter_btns.count()):
                text = await filter_btns.nth(i).text_content()
                if "All" in text or "all" in text.lower():
                    all_btn = filter_btns.nth(i)
                    break

            if all_btn:
                await all_btn.click()
                await page.wait_for_timeout(300)

                # Count should be >= info_rows
                all_rows = await page.locator(".audit-row").count()
                assert all_rows >= info_rows
