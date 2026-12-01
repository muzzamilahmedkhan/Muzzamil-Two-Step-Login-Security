(function () {
	'use strict';

	var CHANNEL_NAME = 'muzzamil_two_step_oauth';
	var POPUP_NAME = 'two-factor-by-z-social-login';

	function randomChannel() {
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

	// Listen for the OAuth popup finishing and navigate this tab to the result.
	if (window.BroadcastChannel) {
		var listener = new BroadcastChannel(CHANNEL_NAME);
		listener.onmessage = function (event) {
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

	var buttons = document.querySelectorAll('[data-two-factor-by-z-oauth]');

	Array.prototype.forEach.call(buttons, function (button) {
		button.addEventListener('click', function (event) {
			if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
				return;
			}

			event.preventDefault();
			var channel = randomChannel();
			try {
				sessionStorage.setItem('zfa_oauth_channel', channel);
			} catch (e) {}

			var url = button.href + (button.href.indexOf('?') === -1 ? '?' : '&') + 'zfa_ch=' + channel;
			var popup = window.open(
				url,
				POPUP_NAME,
				'popup=yes,width=520,height=720,resizable=yes,scrollbars=yes'
			);

			if (!popup) {
				window.location.href = button.href;
				return;
			}

			popup.focus();
		});
	});
})();
