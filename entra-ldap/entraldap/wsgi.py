"""The password portal as a WSGI application, for Apache's mod_wsgi.

entra-ldap-web runs the portal inside Apache, in a mod_wsgi daemon process
that runs as the entra-ldap user, so it needs no port of its own. The
standalone service (`entraldap portal`, which uses waitress) got its secrets
from systemd's EnvironmentFile=. Here nothing loads them, so make_application()
reads the same files itself before it builds the app.
"""
import logging
import os
import shlex

CONFIG = "/etc/entra-ldap/config.yaml"
# ENTRALDAP_KEY and the session key; the client and proxy secrets.
ENV_FILES = ("/etc/entra-ldap/secrets.env", "/etc/entra-ldap/web.env")


def read_env_file(path):
    """The KEY=value lines of an EnvironmentFile=, as a dict.

    Blank lines and lines starting with # or ; are skipped. A value may be
    quoted, as the package writes them: KEY='value'.
    """
    env = {}
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            key, sep, value = line.partition("=")
            key = key.strip()
            if not sep or not key:
                raise ValueError(f"{path}, line {n}: not KEY=value")
            try:
                words = shlex.split(value)
            except ValueError as e:
                raise ValueError(f"{path}, line {n}: {e}") from None
            if len(words) > 1:
                raise ValueError(f"{path}, line {n}: quote a value that has spaces")
            env[key] = words[0] if words else ""
    return env


def make_application(config_path=CONFIG, env_files=ENV_FILES):
    """Load the secrets into os.environ, then build the portal's Flask app.

    The files win over anything already in the environment: they are what
    the package and the admin maintain.
    """
    for path in env_files:
        os.environ.update(read_env_file(path))
    # The portal logs through `logging`; under mod_wsgi stderr is Apache's error log.
    logging.basicConfig(level=logging.INFO, format="entra-ldap-portal: %(levelname)s %(message)s")
    from . import config as config_mod
    from .portal import create_app
    return create_app(config_mod.load(config_path))
