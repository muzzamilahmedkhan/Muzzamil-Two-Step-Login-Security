(function () {
	'use strict';

	var buttons = document.querySelectorAll('[data-two-factor-by-z-oauth]');

	Array.prototype.forEach.call(buttons, function (button) {
		button.addEventListener('click', function (event) {
			if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
				return;
			}

			event.preventDefault();
			var popup = window.open(
				button.href,
				'two-factor-by-z-social-login',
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
