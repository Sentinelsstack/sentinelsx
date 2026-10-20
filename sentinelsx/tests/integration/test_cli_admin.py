"""Integration tests for 'sentinelsx admin' command."""


class TestAdminCommand:
    """Test the admin subcommand."""

    def test_admin_help(self, cli_runner):
        """admin --help should show usage."""
        code, out, err = cli_runner(["admin", "--help"])
        assert code == 0
        assert "create-user" in out
        assert "init-vault" in out
        assert "unlock-vault" in out
        assert "generate-keys" in out

    def test_admin_init_vault(self, cli_runner):
        """admin init-vault should create vault."""
        code, out, err = cli_runner(
            ["admin", "init-vault", "--master-password", "testpass123"]
        )
        assert code == 0
        assert "vault" in out.lower()

    def test_admin_init_vault_requires_password(self, cli_runner):
        """admin init-vault without password should error."""
        code, out, err = cli_runner(["admin", "init-vault"])
        assert code != 0

    def test_admin_create_user(self, cli_runner):
        """admin create-user should create a user."""
        code, out, err = cli_runner(
            [
                "admin",
                "create-user",
                "--username",
                "testuser",
                "--password",
                "TestPass123!",
                "--role",
                "operator",
            ]
        )
        assert code == 0
        assert "user" in out.lower() or "created" in out.lower()

    def test_admin_create_user_requires_args(self, cli_runner):
        """admin create-user without required args should error."""
        code, out, err = cli_runner(["admin", "create-user"])
        assert code != 0

    def test_admin_create_user_invalid_role(self, cli_runner):
        """admin create-user with invalid role should error."""
        code, out, err = cli_runner(
            [
                "admin",
                "create-user",
                "--username",
                "testuser",
                "--password",
                "TestPass123!",
                "--role",
                "invalidrole",
            ]
        )
        assert code != 0

    def test_admin_generate_keys(self, cli_runner):
        """admin generate-keys should generate JWT keys."""
        # First need to init vault
        cli_runner(["admin", "init-vault", "--master-password", "testpass123"])
        code, out, err = cli_runner(
            ["admin", "generate-keys", "--master-password", "testpass123"]
        )
        assert code == 0
        assert "key" in out.lower()

    def test_admin_unlock_vault(self, cli_runner):
        """admin unlock-vault should unlock vault."""
        cli_runner(["admin", "init-vault", "--master-password", "testpass123"])
        code, out, err = cli_runner(
            ["admin", "unlock-vault", "--master-password", "testpass123"]
        )
        assert code == 0

    def test_admin_unlock_vault_wrong_password(self, cli_runner):
        """admin unlock-vault with wrong password should fail."""
        cli_runner(["admin", "init-vault", "--master-password", "testpass123"])
        code, out, err = cli_runner(
            ["admin", "unlock-vault", "--master-password", "wrongpass"]
        )
        assert code != 0
