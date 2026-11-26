"""Verify the published sample and local message editor from the normal entry page."""
import os
from playwright.sync_api import expect, sync_playwright


with sync_playwright() as playwright:
    browser = playwright.chromium.launch(executable_path=os.getenv('CHROMIUM_PATH'))
    page = browser.new_page(viewport={'width': 390, 'height': 844})
    response = page.goto('https://coolcode.ca/mailpath/')
    assert response and response.ok
    expect(page.get_by_role('heading', level=1)).to_have_text('Email header analyzer')
    captured = []
    page.on('request', lambda request: captured.append(request))
    draft = 'Authentication-Results: sample.invalid; spf=pass smtp.mailfrom=sender.example'
    page.get_by_label('Raw message headers').fill(draft)
    page.get_by_role('button', name='Explore a sample email').click()
    expect(page.locator('#hops li')).to_have_count(3)
    expect(page.locator('#auth tr')).to_have_count(3)
    expect(page.locator('#paste')).to_have_value(draft)
    page.get_by_role('button', name='Analyze headers').click()
    expect(page.locator('#hops li')).to_have_count(0)
    expect(page.locator('#auth')).to_contain_text('sample.invalid')
    assert all('sample.invalid' not in request.url and 'sample.invalid' not in (request.post_data or '') for request in captured)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    browser.close()
