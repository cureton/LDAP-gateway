# The entra-ldap password portal, run by Apache's mod_wsgi. The site
# /etc/apache2/sites-available/entra-ldap-web.conf loads it in a daemon
# process running as entra-ldap, with /usr/lib/entra-ldap on its python-path.
from entraldap.wsgi import make_application

application = make_application()
