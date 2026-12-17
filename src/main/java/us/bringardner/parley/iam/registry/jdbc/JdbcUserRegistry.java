/**
 * <PRE>
 *
 * Copyright 2026 <A href="http://bringardner.us/tony">Tony Bringardner</A>
 *
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *
 *
 *	@author Tony Bringardner
 *
 *
 */
package us.bringardner.parley.iam.registry.jdbc;

import java.io.IOException;
import java.security.cert.CertificateEncodingException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.core.BaseObject;
import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.core.setting.SettingType;
import us.bringardner.parley.files.credentials.CredentialRequest;
import us.bringardner.parley.files.credentials.Credentials;
import us.bringardner.parley.files.jdbcfile.pool.ConnectionPool;
import us.bringardner.parley.files.jdbcfile.pool.ConnectionPools;
import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.iam.Credential;
import us.bringardner.parley.iam.EntityId;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.ProtectedResource;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.CertificateCredential;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.credential.TokenCredential;
import us.bringardner.parley.iam.permission.BasicParleyPermission;
import us.bringardner.parley.iam.permission.StandardPermissions;
import us.bringardner.parley.iam.principal.BasicParleyPrincipal;
import us.bringardner.parley.jdbc.schema.InstallReport;

/**
 * A {@link UserRegistry} that keeps its users, groups and domains in a relational database (decisions 116 to 125).
 * It is the module's one public class; the database tables are its own business, and what it offers is
 * {@link UserRegistry} and {@link ParleyPrincipal}.
 * <p>
 * <b>Names.</b> One registry serves every active domain. A user or group is named {@code name@domain}, in any case;
 * the principal carries the name as it was created. A domain is named by its domain name, which has no {@code @}. A bare
 * name (no {@code @}) is a user or group of the {@value #PROPERTY_DOMAIN} setting's domain when there is one and it has
 * such a member, and otherwise a domain of that name. {@link #findUser} and {@link #findDomain} never take one for the other.
 * <p>
 * <b>Reading.</b> Logins and permission checks see what is switched on: an active user or group of an active domain.
 * The reads for a management page ({@link #findDirectGroups}, {@link #isEnabled}, {@link #findPrincipals},
 * {@link #findGrants}) also see what is switched off, never what is deleted. Groups nest: a group can be a member of
 * another group of the same domain, and {@link #findGroups} follows them.
 * <p>
 * <b>Changing.</b> {@link #apply} makes a whole change set in one transaction or none of it. Who may: the application
 * ({@link UserRegistry#SUPER_USER}); an active user who holds the permission {@code admin}, directly or through a
 * group; and, for their own attributes and password only, any active user (decisions 109 and 114). Grants are for the
 * whole server, never for one resource.
 * <p>
 * <b>Settings</b>, each read as {@code <prefix>.<name>} and then as {@code parley.iam.registry.<name>}:
 * {@value #PROPERTY_URL} (required), {@value #PROPERTY_USER}, {@value #PROPERTY_PASSWORD} (a reference such as
 * {@code @keychain:...} is resolved), {@value #PROPERTY_POOL} (parley, hikari or dbcp2),
 * {@value #PROPERTY_UPGRADE_SCHEMA} ({@code false} to only check the tables), {@value #PROPERTY_DOMAIN} (the default
 * domain for bare names; optional), {@value #PROPERTY_MECHANISMS} (what a new domain allows, default
 * {@value #DEFAULT_MECHANISMS}) and {@value #PROPERTY_SCRAM_ITERATIONS}.
 */
public class JdbcUserRegistry extends BaseObject implements UserRegistry {

	private static final System.Logger LOG = System.getLogger(JdbcUserRegistry.class.getName());

	/** The setting that names the database (a JDBC URL), as the JDBC file system's {@code url} */
	public static final String PROPERTY_URL = "url";
	/** The setting that names the database user */
	public static final String PROPERTY_USER = "user";
	/** The setting that holds the database password, or a reference to it such as {@code @keychain:...} */
	public static final String PROPERTY_PASSWORD = "password";
	/** The setting that names the connection pool: parley (the default), hikari or dbcp2 */
	public static final String PROPERTY_POOL = "pool";
	/** The setting that says "false" to leave an older schema as it is (the default makes or upgrades the tables) */
	public static final String PROPERTY_UPGRADE_SCHEMA = "upgradeSchema";
	/** The setting that names the default domain, the one a name with no {@code @domain} part belongs to */
	public static final String PROPERTY_DOMAIN = "domain";
	/** The setting that lists the authentication mechanisms a new domain allows, separated by commas (decision 118) */
	public static final String PROPERTY_MECHANISMS = "mechanisms";
	/** The setting that says how many iterations each new password value has */
	public static final String PROPERTY_SCRAM_ITERATIONS = "scramIterations";

	/** What {@value #PROPERTY_MECHANISMS} is when it is not set */
	public static final String DEFAULT_MECHANISMS = "scram-sha-256";
	public static final int DEFAULT_SCRAM_ITERATIONS = ScramPassword.DEFAULT_ITERATIONS;
	public static final int MIN_SCRAM_ITERATIONS = ScramPassword.DEFAULT_ITERATIONS;
	/** How long {@link #initialize(String)} waits for the pool to start */
	public static final long DEFAULT_POOL_START_MS = 10_000L;

	private static final String TOKEN = "token";
	private static final String CERTIFICATE = "certificate";
	private static final String NOT_EXPIRED = "(c.expires IS NULL OR c.expires > CURRENT_TIMESTAMP)";
	private static final ScramCredentials NOTHING_TO_CHECK = ScramPassword.create("not a real password".toCharArray());

	private Db db;
	private String defaultDomain;
	private List<String> mechanisms = Collections.singletonList(DEFAULT_MECHANISMS);
	private RegistryWriter writer;
	/** What {@link #initialize(String)} opened, for {@link #close()}; null when the registry was given its database */
	private String[] ownedPool;

	/**
	 * A registry to be started with {@link #initialize(String)}, which reads its database from the settings.
	 * It can't be used before that.
	 */
	public JdbcUserRegistry() {
	}

	/**
	 * A registry over a database that someone else opened and closes.
	 *
	 * @param pool the database; whoever opened it closes it
	 * @param defaultDomain the domain a name with no {@code @domain} part belongs to, or null for none
	 * @param mechanisms what a domain made by this registry allows; null or empty for {@value #DEFAULT_MECHANISMS}
	 * @param upgradeSchema true to make or upgrade the tables, false to only check them
	 * @throws UserRegistryUnavailableException when the database can't be used
	 */
	public JdbcUserRegistry(ConnectionPool pool, String defaultDomain, List<String> mechanisms, boolean upgradeSchema)
			throws UserRegistryUnavailableException {
		start(pool, defaultDomain, mechanisms, DEFAULT_SCRAM_ITERATIONS, upgradeSchema);
	}

	private void start(ConnectionPool pool, String domain, List<String> allowed, int iterations, boolean upgrade)
			throws UserRegistryUnavailableException {
		if (iterations < MIN_SCRAM_ITERATIONS) {
			throw new IllegalArgumentException("A password value needs at least " + MIN_SCRAM_ITERATIONS + " iterations");
		}
		List<String> list = new ArrayList<>();
		if (allowed != null) {
			for (String m : allowed) {
				String mechanism = m == null ? "" : m.trim().toLowerCase(Locale.ROOT);
				if (mechanism.isEmpty() || mechanism.length() > 64) {
					throw new IllegalArgumentException("Not an authentication mechanism: " + m);
				}
				if (!list.contains(mechanism)) {
					list.add(mechanism);
				}
			}
		}
		if (list.isEmpty()) {
			list.add(DEFAULT_MECHANISMS);
		}
		Db made = new Db(pool, iterations);
		made.read(con -> {
			try {
				InstallReport report = IamSchema.install(con, upgrade);
				if (report.isChanged()) {
					LOG.log(System.Logger.Level.INFO, "The user registry schema was changed: {0}", report.getRan());
				}
				return report;
			} catch (IOException e) {
				throw new SQLException("The registry's DDL can't be read: " + e.getMessage(), e);
			}
		});
		this.db = made;
		this.defaultDomain = domain == null || domain.trim().isEmpty() ? null : domain.trim();
		this.mechanisms = Collections.unmodifiableList(list);
		this.writer = new RegistryWriter(made, this.defaultDomain, this.mechanisms);
	}

	private String setting(String name) {
		String v = getProperty(propertyName(name));
		if (v == null || v.trim().isEmpty()) {
			v = getProperty(DEFAULT_PROPERTY_PREFIX + "." + name);
		}
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/**
	 * Open the database the settings name, through a pool of parley-files-jdbc, and make or check the tables.
	 *
	 * @throws IOException if {@value #PROPERTY_URL} is missing, the password can't be resolved, a setting is wrong, or the
	 *         pool or the database can't be opened (a {@link UserRegistryUnavailableException})
	 */
	@Override
	public synchronized void initialize(String propertyPrefix) throws IOException {
		if (db != null) {
			throw new IllegalStateException("Already initialized");
		}
		setPropertyPrefix(propertyPrefix == null || propertyPrefix.isEmpty() ? DEFAULT_PROPERTY_PREFIX : propertyPrefix);
		String url = setting(PROPERTY_URL);
		if (url == null) {
			throw new IOException("Can't find the database: set " + propertyName(PROPERTY_URL) + " or " + DEFAULT_PROPERTY_PREFIX + "." + PROPERTY_URL);
		}
		String user = setting(PROPERTY_USER);
		String poolType = setting(PROPERTY_POOL);
		boolean upgrade = !"false".equalsIgnoreCase(setting(PROPERTY_UPGRADE_SCHEMA));
		int iterations = DEFAULT_SCRAM_ITERATIONS;
		String configuredIterations = setting(PROPERTY_SCRAM_ITERATIONS);
		if (configuredIterations != null) {
			try {
				iterations = Integer.parseInt(configuredIterations);
			} catch (NumberFormatException e) {
				throw new IOException(propertyName(PROPERTY_SCRAM_ITERATIONS) + " is not a number: " + configuredIterations);
			}
			if (iterations < MIN_SCRAM_ITERATIONS) {
				throw new IOException(propertyName(PROPERTY_SCRAM_ITERATIONS) + " must be at least " + MIN_SCRAM_ITERATIONS);
			}
		}
		List<String> allowed = Arrays.asList(
				(setting(PROPERTY_MECHANISMS) == null ? DEFAULT_MECHANISMS : setting(PROPERTY_MECHANISMS)).split("[,;\\s]+"));
		String password = null;
		String configured = setting(PROPERTY_PASSWORD);
		if (configured != null) {
			char[] pw = Credentials.secret(configured, new CredentialRequest("jdbc", PROPERTY_PASSWORD, null, user));
			password = new String(pw);
			Arrays.fill(pw, '\0');
		}
		ConnectionPool pool;
		try {
			pool = ConnectionPools.getConnectionPool(poolType, url, user, password);
			if (!pool.awaitStart(DEFAULT_POOL_START_MS)) {
				throw new SQLException("The connection pool did not start in " + DEFAULT_POOL_START_MS + " ms");
			}
		} catch (SQLException e) {
			ConnectionPools.removeConnectionPool(poolType, url, user, password);
			throw new UserRegistryUnavailableException("Can't open the database " + url + ": " + e.getMessage(), e);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new UserRegistryUnavailableException("Interrupted while the connection pool was starting", e);
		}
		try {
			start(pool, setting(PROPERTY_DOMAIN), allowed, iterations, upgrade);
			this.ownedPool = new String[] { poolType, url, user, password };
		} catch (IOException | RuntimeException e) {
			ConnectionPools.removeConnectionPool(poolType, url, user, password);
			db = null;
			writer = null;
			throw e;
		}
	}

	// ---- describing the registry, so an application can set it up ----

	private static String full(String name) {
		return DEFAULT_PROPERTY_PREFIX + "." + name;
	}

	/**
	 * What this registry needs: the database ({@value #PROPERTY_URL}, {@value #PROPERTY_USER}, {@value #PROPERTY_PASSWORD}
	 * and the pool), under the shared prefix {@value #DEFAULT_PROPERTY_PREFIX}.
	 *
	 * @since 2.0.1
	 */
	@Override
	public List<SettingDescriptor> getSettingDescriptors() {
		return List.of(
				SettingDescriptor.builder(full(PROPERTY_URL), SettingType.TEXT).label("Database URL")
						.description("The JDBC URL of the database that holds (or will hold) the users.").required(true).build(),
				SettingDescriptor.builder(full(PROPERTY_USER), SettingType.TEXT).label("Database user")
						.description("The user the registry connects as. Empty: none.").defaultValue("").build(),
				SettingDescriptor.builder(full(PROPERTY_PASSWORD), SettingType.SECRET).label("Database password")
						.description("The password, or a reference to where it is kept (such as @file:/path or @keychain:name).")
						.defaultValue("").build(),
				SettingDescriptor.builder(full(PROPERTY_POOL), SettingType.CHOICE).label("Connection pool")
						.description("The connection pool to use.").allowed("parley", "hikari", "dbcp2")
						.defaultValue("parley").advanced(true).build());
	}

	/**
	 * Is the registry's schema in the database the settings name? Nothing is changed. An error is a database that can't be
	 * reached.
	 *
	 * @since 2.0.1
	 */
	@Override
	public boolean exists(Map<String, String> settings) throws IOException {
		Boolean[] found = new Boolean[1];
		withDatabase(settings, con -> {
			try (ResultSet rs = con.getMetaData().getTables(null, null, null, null)) {
				while (rs.next()) {
					if ("iam_entity".equalsIgnoreCase(rs.getString("TABLE_NAME"))) {
						found[0] = Boolean.TRUE;
						return;
					}
				}
			}
			found[0] = Boolean.FALSE;
		});
		return found[0];
	}

	/**
	 * Make the registry's tables in the database the settings name (no users, no domains). A database that has them is
	 * left as it is.
	 *
	 * @since 2.0.1
	 */
	@Override
	public void create(Map<String, String> settings) throws IOException {
		if (exists(settings)) {
			throw new IOException("The database already has a user registry");
		}
		withDatabase(settings, con -> {
			try {
				IamSchema.install(con, true);
			} catch (IOException e) {
				throw new SQLException("The registry's DDL can't be read: " + e.getMessage(), e);
			}
		});
	}

	private interface WithConnection {
		void run(Connection con) throws SQLException;
	}

	/** Open the database the settings name, for the work, and close what was opened */
	private static void withDatabase(Map<String, String> settings, WithConnection work) throws IOException {
		String url = value(settings, PROPERTY_URL);
		if (url == null) {
			throw new IOException("No database: set " + full(PROPERTY_URL));
		}
		String user = value(settings, PROPERTY_USER);
		String poolType = value(settings, PROPERTY_POOL);
		String configured = value(settings, PROPERTY_PASSWORD);
		String password = null;
		if (configured != null) {
			char[] pw = Credentials.secret(configured, new CredentialRequest("jdbc", PROPERTY_PASSWORD, null, user));
			password = new String(pw);
			Arrays.fill(pw, '\0');
		}
		ConnectionPool pool;
		try {
			pool = ConnectionPools.getConnectionPool(poolType, url, user, password);
		} catch (SQLException e) {
			throw new UserRegistryUnavailableException("Can't open the database " + url + ": " + e.getMessage(), e);
		}
		try {
			if (!pool.awaitStart(DEFAULT_POOL_START_MS)) {
				throw new UserRegistryUnavailableException("The connection pool did not start in " + DEFAULT_POOL_START_MS + " ms", null);
			}
			try (Connection con = pool.getConnection()) {
				work.run(con);
			}
		} catch (SQLException e) {
			throw new UserRegistryUnavailableException("Can't use the database " + url + ": " + e.getMessage(), e);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new UserRegistryUnavailableException("Interrupted while the connection pool was starting", e);
		} finally {
			ConnectionPools.removeConnectionPool(poolType, url, user, password);
		}
	}

	private static String value(Map<String, String> settings, String name) {
		String v = settings == null ? null : settings.get(full(name));
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/** @return the domain a name with no {@code @domain} part belongs to, or null when there is none */
	public String getDefaultDomain() {
		return defaultDomain;
	}

	/** @return the mechanisms a domain made by this registry allows */
	public List<String> getMechanisms() {
		return mechanisms;
	}

	private Db db() {
		Db d = db;
		if (d == null) {
			throw new IllegalStateException("The registry has not been initialized");
		}
		return d;
	}

	// ---------- finding what is switched on ----------

	private Row activeDomain(Connection con, String name) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(Row.ACTIVE + "WHERE e.kind = 'domain' AND e.name_key = ?")) {
			ps.setString(1, Db.key(name));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? Row.of(rs) : null;
			}
		}
	}

	private Row activeMember(Connection con, String local, String domain, boolean onlyUsers) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(Row.ACTIVE + "WHERE e.kind <> 'domain' AND e.name_key = ? AND d.name_key = ?"
				+ (onlyUsers ? " AND e.kind = 'user'" : ""))) {
			ps.setString(1, Db.key(local));
			ps.setString(2, Db.key(domain));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? Row.of(rs) : null;
			}
		}
	}

	private Row activePrincipal(Connection con, String name, boolean onlyUsers) throws SQLException {
		Names n = Names.parse(name);
		if (n == null) {
			return null;
		}
		if (n.domain != null) {
			return activeMember(con, n.local, n.domain, onlyUsers);
		}
		if (defaultDomain != null) {
			Row member = activeMember(con, n.local, defaultDomain, onlyUsers);
			if (member != null) {
				return member;
			}
		}
		return onlyUsers ? null : activeDomain(con, n.local);
	}

	private Row activeById(Connection con, String id) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(Row.ACTIVE + "WHERE e.id = ?")) {
			ps.setString(1, id);
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? Row.of(rs) : null;
			}
		}
	}

	private List<Row> rows(Connection con, String sql, String... values) throws SQLException {
		List<Row> ret = new ArrayList<>();
		try (PreparedStatement ps = con.prepareStatement(sql)) {
			for (int i = 0; i < values.length; i++) {
				ps.setString(i + 1, values[i]);
			}
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					ret.add(Row.of(rs));
				}
			}
		}
		return ret;
	}

	private ParleyPrincipal principalOf(Connection con, Row row) throws SQLException {
		Map<String, Object> attributes = new LinkedHashMap<>();
		try (PreparedStatement ps = con.prepareStatement("SELECT name, attribute_value FROM iam_attribute WHERE entity_id = ? ORDER BY name")) {
			ps.setString(1, row.id);
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					attributes.put(rs.getString(1), rs.getString(2));
				}
			}
		}
		return new BasicParleyPrincipal(EntityId.of(row.id), row.fullName(), row.principalKind(), attributes);
	}

	private Set<ParleyPrincipal> principalsOf(Connection con, List<Row> rows) throws SQLException {
		Set<ParleyPrincipal> ret = new LinkedHashSet<>();
		for (Row row : rows) {
			ret.add(principalOf(con, row));
		}
		return ret;
	}

	/**
	 * The groups a user or group is in, directly or through other groups, not including itself.
	 *
	 * @param activeOnly true for the groups that are switched on (what holds permissions), false for every group that is
	 *        not deleted
	 */
	private List<Row> groupsOf(Connection con, String start, boolean activeOnly) throws SQLException {
		List<Row> found = new ArrayList<>();
		Set<String> seen = new LinkedHashSet<>();
		seen.add(start);
		List<String> todo = new ArrayList<>();
		todo.add(start);
		while (!todo.isEmpty()) {
			String next = todo.remove(todo.size() - 1);
			List<Row> direct = activeOnly
					? rows(con, Row.ACTIVE + "WHERE e.id IN (SELECT group_id FROM iam_membership WHERE user_id = ?) ORDER BY e.name_key", next)
					: rows(con, Row.MANAGED + "AND e.id IN (SELECT group_id FROM iam_membership WHERE user_id = ?) ORDER BY e.name_key", next);
			for (Row group : direct) {
				if (seen.add(group.id)) {
					found.add(group);
					todo.add(group.id);
				}
			}
		}
		return found;
	}

	// ---------- logging in ----------

	@Override
	public boolean supports(Class<? extends Credential> kind, StoredCredentialType stored) {
		String mechanism;
		if (kind == PasswordCredential.class) {
			mechanism = "plain";
		} else if (kind == TokenCredential.class) {
			mechanism = TOKEN;
		} else if (kind == CertificateCredential.class) {
			mechanism = CERTIFICATE;
		} else if (kind == ProofCredential.class && stored != null) {
			mechanism = mechanismFor(stored);
		} else {
			return false;
		}
		if (mechanism == null || db == null) {
			return false;
		}
		try {
			return db.read(con -> {
				// every active domain must allow it, since a server offers a method only when every user can use it
				int domains = count(con, "SELECT COUNT(*) FROM iam_active_entity e WHERE e.kind = 'domain'");
				if (domains == 0) {
					return mechanisms.contains(mechanism);
				}
				try (PreparedStatement ps = con.prepareStatement("SELECT COUNT(*) FROM iam_active_entity e WHERE e.kind = 'domain' AND NOT EXISTS "
						+ "(SELECT 1 FROM iam_domain_auth_mechanism m WHERE m.domain_id = e.id AND m.mechanism = ?)")) {
					ps.setString(1, mechanism);
					try (ResultSet rs = ps.executeQuery()) {
						rs.next();
						return rs.getInt(1) == 0;
					}
				}
			});
		} catch (UserRegistryUnavailableException e) {
			return false;
		}
	}

	private static int count(Connection con, String sql) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(sql); ResultSet rs = ps.executeQuery()) {
			rs.next();
			return rs.getInt(1);
		}
	}

	private static String mechanismFor(StoredCredentialType stored) {
		if (StoredCredentialType.SCRAM_SHA_256.equals(stored)) {
			return RegistryWriter.SCRAM;
		}
		if (StoredCredentialType.SSH_PUBLIC_KEYS.equals(stored)) {
			return "publickey";
		}
		return null;
	}

	@Override
	public AuthenticationResult authenticate(Credential credential) {
		if (credential == null) {
			return AuthenticationResult.refused("no credential");
		}
		try {
			if (credential instanceof ProofCredential) {
				// the framework runs the proof against findStoredCredential
				return AuthenticationResult.unsupported("a proof is checked by the framework from the stored value");
			}
			if (credential instanceof PasswordCredential) {
				return password((PasswordCredential) credential);
			}
			if (credential instanceof TokenCredential && supports(TokenCredential.class, null)) {
				return byKey(TOKEN, LookupKeys.token(((TokenCredential) credential).getToken()), TOKEN);
			}
			if (credential instanceof CertificateCredential && supports(CertificateCredential.class, null)) {
				List<java.security.cert.Certificate> chain = ((CertificateCredential) credential).getChain();
				if (chain.isEmpty()) {
					return AuthenticationResult.refused("no certificate");
				}
				try {
					return byKey(CERTIFICATE, LookupKeys.certificate(chain.get(0)), CERTIFICATE);
				} catch (CertificateEncodingException e) {
					return AuthenticationResult.refused("the certificate can't be read");
				}
			}
			return AuthenticationResult.unsupported("not a kind of credential this registry checks");
		} catch (UserRegistryUnavailableException e) {
			return AuthenticationResult.unavailable(e.getMessage());
		}
	}

	/** A user and the values of one kind of credential it holds */
	private static final class Found {
		final Row user;
		final List<String> values;

		Found(Row user, List<String> values) {
			this.user = user;
			this.values = values;
		}
	}

	private Found findWithCredentials(String userName, String type) throws UserRegistryUnavailableException {
		return db().read(con -> {
			Row user = activePrincipal(con, userName, true);
			if (user == null) {
				return null;
			}
			List<String> values = new ArrayList<>();
			try (PreparedStatement ps = con.prepareStatement("SELECT c.credential_value FROM iam_credential c"
					+ " WHERE c.user_id = ? AND c.credential_type = ? AND " + NOT_EXPIRED + " ORDER BY c.created, c.id")) {
				ps.setString(1, user.id);
				ps.setString(2, type);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						values.add(rs.getString(1));
					}
				}
			}
			return new Found(user, values);
		});
	}

	private AuthenticationResult password(PasswordCredential credential) throws UserRegistryUnavailableException {
		char[] password = credential.getPassword();
		try {
			if (credential.getUser() == null) {
				return AuthenticationResult.refused("no user name");
			}
			Found found = findWithCredentials(credential.getUser(), RegistryWriter.SCRAM);
			if (found == null || found.values.isEmpty()) {
				ScramPassword.verify(password, NOTHING_TO_CHECK); // take as long as for a user who has one
				return AuthenticationResult.refused(found == null ? "unknown user" : "no password");
			}
			for (String stored : found.values) {
				if (ScramPassword.verify(password, ScramCredentials.parse(stored))) {
					ParleyPrincipal principal = findPrincipal(EntityId.of(found.user.id));
					return principal == null ? AuthenticationResult.refused("no longer active")
							: AuthenticationResult.authenticated(principal, "password");
				}
			}
			return AuthenticationResult.refused("wrong password");
		} finally {
			if (password != null) {
				Arrays.fill(password, '\0');
			}
		}
	}

	private AuthenticationResult byKey(String type, String lookupKey, String method) throws UserRegistryUnavailableException {
		ParleyPrincipal principal = db().read(con -> {
			List<Row> rows = rows(con, "SELECT e.id, e.kind, e.name, e.domain_id, d.name, 'active' FROM iam_credential c "
					+ "JOIN iam_active_entity e ON e.id = c.user_id LEFT JOIN iam_entity d ON d.id = e.domain_id "
					+ "WHERE c.credential_type = ? AND c.lookup_key = ? AND " + NOT_EXPIRED, type, lookupKey);
			return rows.size() == 1 ? principalOf(con, rows.get(0)) : null;
		});
		return principal == null ? AuthenticationResult.refused("no active user holds it")
				: AuthenticationResult.authenticated(principal, method);
	}

	@Override
	public StoredCredential findStoredCredential(String user, StoredCredentialType type) throws UserRegistryUnavailableException {
		if (user == null || type == null
				|| (!StoredCredentialType.SCRAM_SHA_256.equals(type) && !StoredCredentialType.SSH_PUBLIC_KEYS.equals(type))) {
			return null;
		}
		Found found = findWithCredentials(user, type.getName());
		if (found == null) {
			return null;
		}
		for (String stored : found.values) {
			if (StoredCredentialType.SCRAM_SHA_256.equals(type)) {
				ScramCredentials credentials = ScramCredentials.parse(stored);
				if (credentials != null) {
					return new StoredCredential(type, credentials);
				}
			} else {
				return new StoredCredential(type, stored);
			}
		}
		return null;
	}

	// ---------- reading, for logins and permission checks (what is switched on) ----------

	@Override
	public ParleyPrincipal findPrincipal(String name) throws UserRegistryUnavailableException {
		if (name == null || name.isEmpty()) {
			return null;
		}
		return db().read(con -> {
			Row row = activePrincipal(con, name, false);
			return row == null ? null : principalOf(con, row);
		});
	}

	@Override
	public ParleyPrincipal findUser(String name) throws UserRegistryUnavailableException {
		if (name == null || name.isEmpty()) {
			return null;
		}
		return db().read(con -> {
			Row row = activePrincipal(con, name, true);
			return row == null ? null : principalOf(con, row);
		});
	}

	@Override
	public ParleyPrincipal findDomain(String name) throws UserRegistryUnavailableException {
		Names n = Names.parse(name);
		if (n == null || n.domain != null) {
			return null;
		}
		return db().read(con -> {
			Row row = activeDomain(con, n.local);
			return row == null ? null : principalOf(con, row);
		});
	}

	@Override
	public ParleyPrincipal findPrincipal(EntityId id) throws UserRegistryUnavailableException {
		if (id == null) {
			return null;
		}
		return db().read(con -> {
			Row row = activeById(con, id.getValue());
			return row == null ? null : principalOf(con, row);
		});
	}

	@Override
	public Set<ParleyPrincipal> findGroups(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		if (principal == null) {
			return Collections.emptySet();
		}
		return db().read(con -> {
			Row row = activeById(con, principal.getId().getValue());
			if (row == null || row.isDomain()) {
				return new LinkedHashSet<ParleyPrincipal>();
			}
			return principalsOf(con, groupsOf(con, row.id, true));
		});
	}

	@Override
	public Set<ParleyPrincipal> findDomains() throws UserRegistryUnavailableException {
		return db().read(con -> principalsOf(con, rows(con, Row.ACTIVE + "WHERE e.kind = 'domain' ORDER BY e.name_key")));
	}

	@Override
	public Set<ParleyPrincipal> findMembers(ParleyPrincipal group) throws UserRegistryUnavailableException {
		if (group == null) {
			return Collections.emptySet();
		}
		return db().read(con -> {
			Row g = activeById(con, group.getId().getValue());
			if (g == null || !g.isGroup()) {
				return new LinkedHashSet<ParleyPrincipal>();
			}
			return principalsOf(con,
					rows(con, Row.ACTIVE + "WHERE e.id IN (SELECT user_id FROM iam_membership WHERE group_id = ?) ORDER BY e.name_key", g.id));
		});
	}

	@Override
	public Set<ParleyPrincipal> findByAttribute(String name, Object value) throws UserRegistryUnavailableException {
		if (name == null || value == null) {
			return Collections.emptySet();
		}
		String text = String.valueOf(value);
		return db().read(con -> principalsOf(con, rows(con, Row.ACTIVE + "WHERE e.id IN (SELECT entity_id FROM iam_attribute "
				+ "WHERE name = ? AND attribute_value = ?) ORDER BY e.name_key", name, text)));
	}

	@Override
	public AuthorizationResult checkPermission(Requester requester, ParleyPermission needed, ProtectedResource resource) {
		ParleyPrincipal principal = requester == null ? null : requester.getPrincipal();
		if (principal == null) {
			return AuthorizationResult.denied("nobody logged in");
		}
		if (needed == null) {
			return AuthorizationResult.denied("no permission asked for");
		}
		try {
			String holds = db().read(con -> {
				Row user = activeById(con, principal.getId().getValue());
				return user == null || !user.isUser() ? null : heldPermissionThatCovers(con, user, needed);
			});
			if (holds != null) {
				return AuthorizationResult.allowed(principal.getName() + " holds " + holds);
			}
			return AuthorizationResult.denied(principal.getName() + " holds nothing that covers " + needed);
		} catch (UserRegistryUnavailableException e) {
			return AuthorizationResult.unavailable(e.getMessage());
		}
	}

	/**
	 * What is granted here is about the whole server, so what is needed is compared in its server-wide form.
	 *
	 * @return the name of a permission the user holds, directly or through its groups, that covers what is needed; null for none
	 */
	private String heldPermissionThatCovers(Connection con, Row user, ParleyPermission needed) throws SQLException {
		ParleyPermission serverWide = needed.getResourceId() == null ? needed : new BasicParleyPermission(needed.getName(), null);
		List<String> holders = new ArrayList<>();
		holders.add(user.id);
		for (Row group : groupsOf(con, user.id, true)) {
			holders.add(group.id);
		}
		for (String holder : holders) {
			try (PreparedStatement ps = con.prepareStatement("SELECT permission FROM iam_grant WHERE entity_id = ?")) {
				ps.setString(1, holder);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						if (new BasicParleyPermission(rs.getString(1), null).implies(serverWide)) {
							return rs.getString(1);
						}
					}
				}
			}
		}
		return null;
	}

	// ---------- reading, for managing (also what is switched off) ----------

	private Row managed(Connection con, ParleyPrincipal principal) throws SQLException {
		if (principal == null) {
			throw new IllegalArgumentException("No principal");
		}
		Row row = Row.byId(con, principal.getId().getValue());
		if (row == null) {
			throw new IllegalArgumentException("There is no such user, group or domain in this registry: " + principal);
		}
		return row;
	}

	@Override
	public Set<ParleyPrincipal> findDirectGroups(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		return db().read(con -> {
			Row row = managed(con, principal);
			if (row.isDomain()) {
				return new LinkedHashSet<ParleyPrincipal>();
			}
			return principalsOf(con, rows(con,
					Row.MANAGED + "AND e.id IN (SELECT group_id FROM iam_membership WHERE user_id = ?) ORDER BY e.name_key", row.id));
		});
	}

	@Override
	public boolean isEnabled(ParleyPrincipal user) throws UserRegistryUnavailableException {
		if (user == null) {
			return false;
		}
		if (user.getKind() != UserRegistry.Kind.USER) {
			return true; // a group or a domain has no on and off
		}
		return db().read(con -> {
			Row row = Row.byId(con, user.getId().getValue());
			return row != null && row.isOn();
		});
	}

	@Override
	public List<ParleyPrincipal> findPrincipals(String prefix, Kind kind, int limit) throws UserRegistryUnavailableException {
		String wanted = prefix == null ? "" : prefix;
		int at = wanted.indexOf('@');
		String domainPrefix = at < 0 ? null : Db.key(wanted.substring(at + 1));
		StringBuilder sql = new StringBuilder(Row.MANAGED);
		if (kind == Kind.USER) {
			sql.append("AND e.kind = 'user' ");
		} else if (kind == Kind.GROUP) {
			sql.append("AND e.kind = 'group' ");
		} else if (kind == Kind.DOMAIN) {
			sql.append("AND e.kind = 'domain' ");
		}
		String like;
		if (at < 0) {
			sql.append("AND e.name_key LIKE ? ESCAPE '!'");
			like = escape(Db.key(wanted)) + "%";
		} else {
			// the part before the @ is a whole name, since a name is followed by its @domain
			sql.append("AND e.kind <> 'domain' AND e.name_key = ?");
			like = Db.key(wanted.substring(0, at));
		}
		return db().read(con -> {
			List<Row> found = new ArrayList<>();
			for (Row row : rows(con, sql.toString(), like)) {
				if (domainPrefix == null || Db.key(row.domainName).startsWith(domainPrefix)) {
					found.add(row);
				}
			}
			Collections.sort(found, (a, b) -> Db.key(a.fullName()).compareTo(Db.key(b.fullName())));
			List<ParleyPrincipal> ret = new ArrayList<>();
			for (Row row : found) {
				if (limit > 0 && ret.size() >= limit) {
					break;
				}
				ret.add(principalOf(con, row));
			}
			return ret;
		});
	}

	private static String escape(String text) {
		return text.replace("!", "!!").replace("%", "!%").replace("_", "!_");
	}

	@Override
	public boolean supportsGrant(boolean toGroup, boolean onResource) {
		return !onResource;
	}

	@Override
	public Set<ParleyPermission> findGrants(ParleyPrincipal holder) throws UserRegistryUnavailableException {
		return db().read(con -> {
			Row row = managed(con, holder);
			Set<ParleyPermission> ret = new LinkedHashSet<>();
			try (PreparedStatement ps = con.prepareStatement("SELECT permission FROM iam_grant WHERE entity_id = ? ORDER BY permission")) {
				ps.setString(1, row.id);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						ret.add(new BasicParleyPermission(rs.getString(1), null));
					}
				}
			}
			return ret;
		});
	}

	// ---------- changing ----------

	@Override
	public boolean canModify(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		if (principal == null) {
			return false;
		}
		if (UserRegistry.isSuperUser(principal)) {
			return true;
		}
		return db().read(con -> isAdmin(con, activeById(con, principal.getId().getValue())));
	}

	private boolean isAdmin(Connection con, Row user) throws SQLException {
		return user != null && user.isUser()
				&& heldPermissionThatCovers(con, user, new BasicParleyPermission(StandardPermissions.ADMIN, null)) != null;
	}

	/** May this principal make every step? An administrator may; anyone else only their own attributes and password */
	private boolean allowed(ParleyPrincipal principal, PrincipalChanges changes) throws UserRegistryUnavailableException {
		return db().read(con -> {
			Row asker = activeById(con, principal.getId().getValue());
			if (asker == null || !asker.isUser()) {
				return false;
			}
			Boolean admin = null;
			for (PrincipalChanges.Step step : changes.getSteps()) {
				if (step.isOwnData(principal.getName()) && isMe(step.getName(), asker)) {
					continue; // a user owns their own data (decisions 109 and 114)
				}
				if (admin == null) {
					admin = isAdmin(con, asker);
				}
				if (!admin) {
					return false;
				}
			}
			return admin != null || !changes.isEmpty() || isAdmin(con, asker);
		});
	}

	/** Does this name point at that user? Decided from the stored user, not from what the caller says about itself */
	private boolean isMe(String name, Row asker) {
		Names n = Names.parse(name);
		if (n == null) {
			return false;
		}
		String domain = n.domain != null ? n.domain : defaultDomain;
		return domain != null && Db.key(n.local).equals(Db.key(asker.name)) && Db.key(domain).equals(Db.key(asker.domainName));
	}

	@Override
	public boolean apply(ParleyPrincipal principal, PrincipalChanges changes) throws UserRegistryUnavailableException {
		if (changes == null) {
			throw new IllegalArgumentException("No changes");
		}
		if (principal == null) {
			return false;
		}
		if (!UserRegistry.isSuperUser(principal) && !allowed(principal, changes)) {
			return false;
		}
		if (changes.isEmpty()) {
			return true;
		}
		db().write(con -> {
			for (PrincipalChanges.Step step : changes.getSteps()) {
				writer.run(con, step);
			}
			return Boolean.TRUE;
		});
		return true;
	}

	@Override
	public synchronized void close() {
		// a database given to the constructor belongs to whoever opened it; a pool made by initialize is closed here
		String[] pool = ownedPool;
		ownedPool = null;
		if (pool != null) {
			ConnectionPools.removeConnectionPool(pool[0], pool[1], pool[2], pool[3]);
		}
	}
}
