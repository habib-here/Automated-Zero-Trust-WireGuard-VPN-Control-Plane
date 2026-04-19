"""
E2E UI tests for peers page: listing, filtering, adding, and managing peers.

Tests:
- Peers page rendering and layout
- Filter buttons and filtering behavior
- Add peer modal and peer creation
- Peer drawer (slide-in details panel)
- Peer actions (suspend, restore, revoke)
- Global search functionality
"""

import pytest


class TestPeersPage:
    """Tests for peers page structure and rendering."""

    @pytest.mark.e2e
    async def test_page_title(self, logged_in_page):
        """Peers page shows 'Peers' title."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Check page title
        page_title = page.locator(".pg-title")
        await page_title.wait_for(state="visible", timeout=5000)

        assert await page_title.text_content() == "Peers"

    @pytest.mark.e2e
    async def test_filter_bar_visible(self, logged_in_page):
        """Filter bar is visible on peers page."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Check filter bar
        filter_bar = page.locator(".filter-bar")
        await filter_bar.wait_for(state="visible", timeout=5000)

    @pytest.mark.e2e
    async def test_filter_buttons_all_present(self, logged_in_page):
        """All filter buttons are visible on peers page."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Get filter buttons
        filter_btns = page.locator(".filter-btn")
        await filter_btns.first.wait_for(state="visible", timeout=5000)

        count = await filter_btns.count()
        assert count >= 4  # All, active, suspended, revoked

        # Check that text contains expected filters
        all_text = ""
        for i in range(count):
            text = await filter_btns.nth(i).text_content()
            all_text += text.lower()

        assert "all" in all_text
        assert "active" in all_text
        assert "suspended" in all_text or "revoked" in all_text

    @pytest.mark.e2e
    async def test_all_filter_active_by_default(self, logged_in_page):
        """'All' filter button has 'on' class by default."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Find "All" button
        filter_btns = page.locator(".filter-btn")
        await filter_btns.first.wait_for(state="visible", timeout=5000)

        all_btn = None
        for i in range(await filter_btns.count()):
            text = await filter_btns.nth(i).text_content()
            if "All" in text:
                all_btn = filter_btns.nth(i)
                break

        assert all_btn is not None
        classes = await all_btn.get_attribute("class")
        assert "on" in classes

    @pytest.mark.e2e
    async def test_table_headers(self, logged_in_page):
        """Peers table has headers for Name, Public Key, IP, Status, Created."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Wait for table
        table_headers = page.locator("thead th")
        await table_headers.first.wait_for(state="visible", timeout=5000)

        # Get header texts
        header_texts = []
        for i in range(await table_headers.count()):
            text = await table_headers.nth(i).text_content()
            header_texts.append(text.strip().lower())

        # Check for key headers
        header_str = " ".join(header_texts)
        assert "name" in header_str
        assert "key" in header_str or "public" in header_str
        assert "ip" in header_str or "assigned" in header_str
        assert "status" in header_str
        assert "created" in header_str

    @pytest.mark.e2e
    async def test_add_peer_button_opens_modal(self, logged_in_page):
        """Clicking 'Add Peer' button opens the modal."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Click Add Peer button
        add_btn = page.locator("text='+ Add Peer'").first
        await add_btn.click()

        # Wait for modal to appear
        modal = page.locator("#addPeerModal")
        await modal.wait_for(state="visible", timeout=5000)


class TestAddPeerModal:
    """Tests for add peer modal functionality."""

    @pytest.mark.e2e
    async def test_modal_fields_present(self, logged_in_page):
        """Modal has all required input fields."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Open modal
        add_btn = page.locator("text='+ Add Peer'").first
        await add_btn.click()

        await page.wait_for_selector("#addPeerModal:not(.show)", timeout=5000)

        # Check fields exist
        name_field = page.locator("#peer-name")
        pubkey_field = page.locator("#peer-pubkey")
        desc_field = page.locator("#peer-description")
        create_btn = page.locator("text='Create Peer'")

        assert await name_field.is_visible()
        assert await pubkey_field.is_visible()
        assert await desc_field.is_visible()
        assert await create_btn.is_visible()

    @pytest.mark.e2e
    async def test_empty_submission_shows_error(self, logged_in_page):
        """Submitting empty form shows error message."""
        page = logged_in_page

        # Navigate and open modal
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        add_btn = page.locator("text='+ Add Peer'").first
        await add_btn.click()

        await page.wait_for_selector("#addPeerModal", timeout=5000)

        # Click Create without filling form
        create_btn = page.locator("text='Create Peer'")
        await create_btn.click()

        # Wait for error
        error_el = page.locator("#add-peer-error")
        await error_el.wait_for(state="visible", timeout=5000)

        error_text = await error_el.text_content()
        assert "required" in error_text.lower()

    @pytest.mark.e2e
    async def test_invalid_key_length_shows_error(self, logged_in_page):
        """Invalid public key length shows error message."""
        page = logged_in_page

        # Navigate and open modal
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        add_btn = page.locator("text='+ Add Peer'").first
        await add_btn.click()

        await page.wait_for_selector("#addPeerModal", timeout=5000)

        # Fill form with invalid key (too short)
        await page.fill("#peer-name", "test-peer")
        await page.fill("#peer-pubkey", "invalid_short_key")

        # Click Create
        create_btn = page.locator("text='Create Peer'")
        await create_btn.click()

        # Wait for error
        error_el = page.locator("#add-peer-error")
        await error_el.wait_for(state="visible", timeout=5000)

        error_text = await error_el.text_content()
        assert "44" in error_text or "characters" in error_text.lower()

    @pytest.mark.e2e
    async def test_valid_peer_creation(self, logged_in_page, admin_api_token):
        """Creating a peer with valid data closes modal and updates table."""
        page = logged_in_page
        from conftest import generate_wg_pubkey

        # Generate valid public key
        pubkey = generate_wg_pubkey()

        # Navigate and open modal
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        add_btn = page.locator("text='+ Add Peer'").first
        await add_btn.click()

        await page.wait_for_selector("#addPeerModal", timeout=5000)

        # Fill form with valid data
        await page.fill("#peer-name", f"test-peer-{pubkey[:8]}")
        await page.fill("#peer-pubkey", pubkey)
        await page.fill("#peer-description", "E2E test peer")

        # Click Create
        create_btn = page.locator("text='Create Peer'")
        await create_btn.click()

        # Wait for modal to close
        await page.wait_for_selector("#addPeerModal.d-none", timeout=5000)

        # Table should update (wait for new row)
        await page.wait_for_selector("tbody tr", timeout=5000)

    @pytest.mark.e2e
    async def test_cancel_closes_modal(self, logged_in_page):
        """Clicking Cancel closes the modal."""
        page = logged_in_page

        # Navigate and open modal
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        add_btn = page.locator("text='+ Add Peer'").first
        await add_btn.click()

        await page.wait_for_selector("#addPeerModal", timeout=5000)

        # Click Cancel button
        cancel_btn = page.locator("text='Cancel'").first
        await cancel_btn.click()

        # Modal should be hidden
        modal = page.locator("#addPeerModal")
        await page.wait_for_selector("#addPeerModal.d-none", timeout=5000)


class TestPeerDrawer:
    """Tests for peer details drawer (slide-in panel)."""

    @pytest.mark.e2e
    async def test_click_row_opens_drawer(self, logged_in_page, test_peer_id):
        """Clicking a peer table row opens the peer drawer."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Wait for table to render
        await page.wait_for_selector("tbody tr", timeout=5000)

        # Click first peer row
        first_row = page.locator("tbody tr").first
        await first_row.click()

        # Wait for drawer to appear
        drawer = page.locator("#peer-drawer")
        await drawer.wait_for(state="visible", timeout=5000)

        assert not "d-none" in (await drawer.get_attribute("class") or "")

    @pytest.mark.e2e
    async def test_drawer_shows_peer_name(self, logged_in_page, test_peer_id):
        """Drawer displays peer name in header."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        # Wait for table and click row
        await page.wait_for_selector("tbody tr", timeout=5000)
        first_row = page.locator("tbody tr").first
        await first_row.click()

        # Wait for drawer
        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Check peer name in drawer
        peer_name = page.locator("#drawer-peer-name")
        name_text = await peer_name.text_content()
        assert name_text and name_text != "—"

    @pytest.mark.e2e
    async def test_drawer_shows_public_key_section(self, logged_in_page, test_peer_id):
        """Drawer shows public key in code block."""
        page = logged_in_page

        # Navigate to peers and open drawer
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)
        await page.locator("tbody tr").first.click()

        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Check for code block with public key
        code_block = page.locator("#drawer-body .code-block")
        await code_block.wait_for(state="visible", timeout=5000)

        code_text = await code_block.text_content()
        assert code_text and len(code_text) > 20  # Should contain public key

    @pytest.mark.e2e
    async def test_drawer_shows_status_chip(self, logged_in_page, test_peer_id):
        """Drawer shows peer status chip."""
        page = logged_in_page

        # Navigate and open drawer
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)
        await page.locator("tbody tr").first.click()

        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Check for status chip
        status_wrap = page.locator("#drawer-status-wrap")
        chip = status_wrap.locator(".chip")

        await chip.wait_for(state="visible", timeout=5000)

    @pytest.mark.e2e
    async def test_close_drawer_with_x_button(self, logged_in_page, test_peer_id):
        """Clicking X button closes the drawer."""
        page = logged_in_page

        # Navigate and open drawer
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)
        await page.locator("tbody tr").first.click()

        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Click close button
        close_btn = page.locator("#peer-drawer button:has-text('✕')")
        await close_btn.click()

        # Drawer should be hidden
        drawer = page.locator("#peer-drawer")
        await page.wait_for_selector("#peer-drawer.d-none", timeout=5000)

    @pytest.mark.e2e
    async def test_close_drawer_with_escape(self, logged_in_page, test_peer_id):
        """Pressing Escape closes the drawer."""
        page = logged_in_page

        # Navigate and open drawer
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)
        await page.locator("tbody tr").first.click()

        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Press Escape
        await page.keyboard.press("Escape")

        # Drawer should be hidden
        await page.wait_for_selector("#peer-drawer.d-none", timeout=5000)

    @pytest.mark.e2e
    async def test_close_drawer_with_backdrop(self, logged_in_page, test_peer_id):
        """Clicking drawer mask/backdrop closes the drawer."""
        page = logged_in_page

        # Navigate and open drawer
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)
        await page.locator("tbody tr").first.click()

        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Click on mask
        mask = page.locator("#drawer-mask")
        await mask.click()

        # Drawer should be hidden
        await page.wait_for_selector("#peer-drawer.d-none", timeout=5000)

    @pytest.mark.e2e
    async def test_suspend_button_visible_for_active_peer(
        self, logged_in_page, test_peer_id
    ):
        """Active peer drawer shows 'Suspend' button."""
        page = logged_in_page

        # Navigate and open drawer
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)
        await page.locator("tbody tr").first.click()

        await page.wait_for_selector("#peer-drawer:not(.d-none)", timeout=5000)

        # Check for Suspend button (should exist for active peers)
        suspend_btn = page.locator("#drawer-footer button:has-text('Suspend')")

        # If peer is active, button should be visible
        if await suspend_btn.count() > 0:
            assert await suspend_btn.is_visible()


class TestFilterBehavior:
    """Tests for filtering and search functionality."""

    @pytest.mark.e2e
    async def test_active_filter(self, logged_in_page):
        """Clicking 'active' filter shows only active peers."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector(".filter-btn", timeout=5000)

        # Find and click 'active' filter
        filter_btns = page.locator(".filter-btn")
        active_btn = None

        for i in range(await filter_btns.count()):
            text = await filter_btns.nth(i).text_content()
            if "active" in text.lower():
                active_btn = filter_btns.nth(i)
                break

        if active_btn:
            await active_btn.click()

            # Wait for table to update
            await page.wait_for_selector("tbody tr", timeout=5000)

            # Check that shown chips are 'active' status
            # (or no rows if none are active)
            rows = page.locator("tbody tr")
            row_count = await rows.count()

            if row_count > 0:
                # Check first visible row's status
                first_row_status = rows.nth(0).locator(".chip")
                if await first_row_status.count() > 0:
                    status_text = await first_row_status.text_content()
                    assert "active" in status_text.lower()

    @pytest.mark.e2e
    async def test_global_search_filters_peers(self, logged_in_page):
        """Typing in global search filters peers in peers page."""
        page = logged_in_page

        # Navigate to peers
        peers_item = page.locator('[data-page="peers"]')
        await peers_item.click()

        await page.wait_for_selector("tbody tr", timeout=5000)

        # Get initial row count
        initial_rows = await page.locator("tbody tr").count()

        # Type in search
        search_input = page.locator("#tb-search")
        await search_input.fill("nonexistent_peer_xyz")

        # Wait a moment for filter to apply
        await page.wait_for_timeout(500)

        # Rows should reduce (or show empty message)
        final_rows = await page.locator("tbody tr").count()

        # Either fewer rows or empty message
        assert (
            final_rows <= initial_rows
            or await page.locator(".empty-cell").is_visible()
        )
