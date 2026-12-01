(function () {
	'use strict';

	// 0a. OAuth popup handshake — open provider auth in a popup and let it
	// notify this tab when it finishes (works even if window.opener is blocked).
	var OAUTH_CHANNEL = 'muzzamil_two_step_oauth';
	var OAUTH_POPUP = 'two-factor-by-z-social-login';

	function randomOAuthChannel() {
		var bytes = new Uint8Array(16);
		if (window.crypto && window.crypto.getRandomValues) {
			window.crypto.getRandomValues(bytes);
		} else {
			for (var i = 0; i < bytes.length; i++) {
				bytes[i] = Math.floor(Math.random() * 256);
			}
		}
		return Array.prototype.map.call(bytes, function (b) {
			return (b + 256).toString(16).slice(1);
		}).join('');
	}

	if (window.BroadcastChannel) {
		var oauthListener = new BroadcastChannel(OAUTH_CHANNEL);
		oauthListener.onmessage = function (event) {
			var data = event.data || {};
			var expected = null;
			try {
				expected = sessionStorage.getItem('zfa_oauth_channel');
			} catch (e) {}
			if (expected && data.channel === expected && data.destination) {
				try {
					sessionStorage.removeItem('zfa_oauth_channel');
				} catch (e) {}
				window.location.href = data.destination;
			}
		};
	}

	var oauthButtons = document.querySelectorAll('[data-two-factor-by-z-oauth]');
	Array.prototype.forEach.call(oauthButtons, function (button) {
		button.addEventListener('click', function (event) {
			if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
				return;
			}
			event.preventDefault();
			var channel = randomOAuthChannel();
			try {
				sessionStorage.setItem('zfa_oauth_channel', channel);
			} catch (e) {}
			var url = button.href + (button.href.indexOf('?') === -1 ? '?' : '&') + 'zfa_ch=' + channel;
			var popup = window.open(url, OAUTH_POPUP, 'popup=yes,width=520,height=720,resizable=yes,scrollbars=yes');
			if (!popup) {
				window.location.href = button.href;
				return;
			}
			popup.focus();
		});
	});

	// 0b. Branded preloader — fade out once the page has loaded.
	var preloader = document.getElementById('two-factor-by-z-preloader');
	function hidePreloader() {
		if (!preloader || preloader.classList.contains('is-done')) {
			return;
		}
		preloader.classList.add('is-done');
		setTimeout(function () {
			if (preloader.parentNode) {
				preloader.parentNode.removeChild(preloader);
			}
		}, 450);
	}
	if (document.readyState === 'complete') {
		hidePreloader();
	} else {
		window.addEventListener('load', hidePreloader);
	}
	// Fallback: never trap the user behind the preloader.
	setTimeout(hidePreloader, 3000);

	// 1. QR code generator for authenticator app enrollment
	var qrContainers = document.querySelectorAll('.two-factor-by-z__qr[data-otpauth]');
	Array.prototype.forEach.call(qrContainers, function (container) {
		try {
			if (typeof window.qrcode !== 'function') {
				throw new Error('QR encoder unavailable');
			}

			var qr = window.qrcode(0, 'M');
			qr.addData(container.getAttribute('data-otpauth'));
			qr.make();
			container.innerHTML = qr.createSvgTag({
				cellSize: 5,
				margin: 4,
				scalable: true,
				alt: {
					text: 'Scan this QR code with your authenticator app',
					id: 'two-factor-by-z-qr-description'
				}
			});
		} catch (error) {
			container.textContent = 'The QR code could not be created. Enter the setup key shown beside it manually.';
		}
	});

	// 2. Recovery codes copy handler
	var copyButton = document.querySelector('[data-copy-codes]');
	if (copyButton) {
		copyButton.addEventListener('click', function () {
			var status = document.querySelector('[data-copy-status]');
			var codes = Array.prototype.map.call(
				document.querySelectorAll('.two-factor-by-z__codes code'),
				function (code) {
					return code.textContent;
				}
			).join('\n');

			function copied() {
				if (status) {
					status.textContent = 'Recovery codes copied.';
				}
			}

			function failed() {
				if (status) {
					status.textContent = 'Copy failed. Select and copy the codes manually.';
				}
			}

			if (navigator.clipboard && window.isSecureContext) {
				navigator.clipboard.writeText(codes).then(copied, failed);
				return;
			}

			var textarea = document.createElement('textarea');
			textarea.value = codes;
			textarea.setAttribute('readonly', 'readonly');
			textarea.style.position = 'fixed';
			textarea.style.left = '-9999px';
			document.body.appendChild(textarea);
			textarea.select();

			try {
				if (document.execCommand('copy')) {
					copied();
				} else {
					failed();
				}
			} catch (error) {
				failed();
			}

			document.body.removeChild(textarea);
		});
	}

	// 3. Robust modal handling for Setup with Google, Microsoft, Facebook
	document.addEventListener('click', function (e) {
		// Open config modal
		var openBtn = e.target.closest('[data-zfa-open-config]');
		if (openBtn) {
			e.preventDefault();
			var provider = openBtn.getAttribute('data-zfa-open-config');
			var modal = document.getElementById('zfa-modal-' + provider);
			if (modal) {
				modal.style.display = 'flex';
				var firstInput = modal.querySelector('input[type="text"]');
				if (firstInput) {
					setTimeout(function () {
						firstInput.focus();
					}, 50);
				}
			}
			return;
		}

		// Close modal button
		var closeBtn = e.target.closest('[data-zfa-close-modal]');
		if (closeBtn) {
			e.preventDefault();
			var parentModal = closeBtn.closest('.two-factor-by-z-modal-backdrop');
			if (parentModal) {
				parentModal.style.display = 'none';
			}
			return;
		}

		// Click on backdrop outside modal dialog
		if (e.target.classList && e.target.classList.contains('two-factor-by-z-config-modal')) {
			e.target.style.display = 'none';
			return;
		}

		// Copy redirect URI button
		var copyBtn = e.target.closest('[data-zfa-copy]');
		if (copyBtn) {
			e.preventDefault();
			var text = copyBtn.getAttribute('data-zfa-copy');
			var orig = copyBtn.textContent;
			function onCopied() {
				copyBtn.textContent = 'Copied!';
				setTimeout(function () {
					copyBtn.textContent = orig;
				}, 2000);
			}

			if (navigator.clipboard && window.isSecureContext) {
				navigator.clipboard.writeText(text).then(onCopied);
				return;
			}
			var ta = document.createElement('textarea');
			ta.value = text;
			ta.style.position = 'fixed';
			ta.style.left = '-9999px';
			document.body.appendChild(ta);
			ta.select();
			try {
				document.execCommand('copy');
				onCopied();
			} catch (err) {}
			document.body.removeChild(ta);
		}
	});

	// Close modals on Escape key
	document.addEventListener('keydown', function (e) {
		if (e.key === 'Escape' || e.keyCode === 27) {
			var openModals = document.querySelectorAll('.two-factor-by-z-config-modal');
			Array.prototype.forEach.call(openModals, function (m) {
				m.style.display = 'none';
			});
		}
	});
})();
