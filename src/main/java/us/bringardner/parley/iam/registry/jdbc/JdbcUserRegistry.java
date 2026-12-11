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
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.core.BaseObject;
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
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.domain.Domain;
import us.bringardner.parley.iam.domain.DomainChanges;
import us.bringardner.parley.iam.domain.LoginResult;
import us.bringardner.parley.iam.permission.BasicParleyPermission;
import us.bringardner.parley.iam.permission.StandardPermissions;
import us.bringardner.parley.iam.principal.BasicParleyPrincipal;

/**
 * Today's {@link UserRegistry} over one domain of the database
 * registry, so a server that asks for a user registry can be given the database without change
 * (decision 55: the old and the new interfaces live side by side).
 * <p>
 * It behaves as {@code FileUserRegistry} does, except where the new model is wider: a user also
 * holds what its groups are granted, a permission is a name for the whole server (no resource
 * ids), and a user's password is one SCRAM value (decision 63). User and group names are the
 * domain's own names, with no {@code @domain} part. What is read for logins and for asking who
 * may do what sees active users and groups only; what is read to manage them also sees users
 * that are switched off (inactive, locked, pending), never deleted ones.
 * <p>
 * Who may change the domain: an active user of it who holds {@code admin}, directly or through a
 * group ({@link #canModify}); {@link #apply(ParleyPrincipal, PrincipalChanges)} makes the whole
 * change set or, for anyone else, none of it. The grants table keeps plain permission names, so
 * there is no authority over one group alone. The application changes the domain as
 * {@link UserRegistry#SUPER_USER}; {@code apply} is the only way to change it. The single-step
 * methods are protected and don't check who is asking; they are what {@code apply} is made of.
 * <p>
 * Passwords that come in are copied by the change set and wiped by it; the callers' arrays are
 * wiped here too.
 */
public final class JdbcUserRegistry extends BaseObject implements UserRegistry {

	private static final String ACTIVE = "active";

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
	/** The setting that names the domain whose users this registry serves */
	public static final String PROPERTY_DOMAIN = "domain";
	/** How long {@link #initialize(String)} waits for the pool to start */
	public static final long DEFAULT_POOL_START_MS = 10_000L;

	private Db db;
	private JdbcDomain domain;
	/** What {@link #initialize(String)} opened, for {@link #close()}; null when the registry was given its database */
	private String[] ownedPool;

	/**
	 * A registry to be started with {@link #initialize(String)}, which reads its database from the settings.
	 * It can't be used before that.
	 */
	public JdbcUserRegistry() {
	}

	/**
	 * @param registry the database registry
	 * @param domainName the domain whose users this registry serves
	 * @throws IllegalArgumentException when there is no such domain
	 * @throws UserRegistryUnavailableException when the database can't be read
	 */
	public JdbcUserRegistry(JdbcDomainRegistry registry, String domainName) throws UserRegistryUnavailableException {
		Domain found = registry.findDomain(domainName)
				.orElseThrow(() -> new IllegalArgumentException("There is no domain named " + domainName));
		this.db = registry.db();
		this.domain = (JdbcDomain) found;
	}

	private String setting(String name) {
		String v = getProperty(propertyName(name));
		if (v == null || v.trim().isEmpty()) {
			v = getProperty(DEFAULT_PROPERTY_PREFIX + "." + name);
		}
		return v == null || v.trim().isEmpty() ? null : v.trim();
	}

	/**
	 * Open the database the settings name, through a pool of parley-files-jdbc, and serve the domain they name. Each
	 * setting is looked up as {@code <propertyPrefix>.<name>}, then as {@code parley.iam.registry.<name>}. They are
	 * the JDBC file system's own: {@value #PROPERTY_URL} (required), {@value #PROPERTY_USER}, {@value #PROPERTY_PASSWORD}
	 * (a reference such as {@code @keychain:...} is resolved), {@value #PROPERTY_POOL}, {@value #PROPERTY_UPGRADE_SCHEMA},
	 * and {@value #PROPERTY_DOMAIN} (required).
	 *
	 * @throws IOException if a required setting is missing, the password can't be resolved, the pool or the database
	 *         can't be opened (a {@link UserRegistryUnavailableException}), or there is no such domain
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
		String domainName = setting(PROPERTY_DOMAIN);
		if (domainName == null) {
			throw new IOException("Can't find the domain: set " + propertyName(PROPERTY_DOMAIN) + " or " + DEFAULT_PROPERTY_PREFIX + "." + PROPERTY_DOMAIN);
		}
		String user = setting(PROPERTY_USER);
		String poolType = setting(PROPERTY_POOL);
		boolean upgrade = !"false".equalsIgnoreCase(setting(PROPERTY_UPGRADE_SCHEMA));
		String password = null;
		String configured = setting(PROPERTY_PASSWORD);
		if (configured != null) {
			char[] pw = Credentials.secret(configured, new CredentialRequest("jdbc", PROPERTY_PASSWORD, null, user));
			password = new String(pw);
			java.util.Arrays.fill(pw, '\0');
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
			JdbcDomainRegistry registry = JdbcDomainRegistry.open(new PoolDataSource(pool), upgrade);
			Domain found = registry.findDomain(domainName)
					.orElseThrow(() -> new IOException("There is no domain named " + domainName + " in " + url));
			this.db = registry.db();
			this.domain = (JdbcDomain) found;
			this.ownedPool = new String[] { poolType, url, user, password };
		} catch (IOException | RuntimeException e) {
			ConnectionPools.removeConnectionPool(poolType, url, user, password);
			throw e;
		}
	}

	/** A row of iam_entity, before it is made into a principal */
	private static final class Row {
		final String id;
		final String kind;
		final String name;
		final boolean active;

		Row(String id, String kind, String name, boolean active) {
			this.id = id;
			this.kind = kind;
			this.name = name;
			this.active = active;
		}

		boolean isGroup() {
			return "group".equals(kind);
		}
	}

	// ---------- logging in ----------

	@Override
	public boolean supports(Class<? extends Credential> kind, StoredCredentialType stored) {
		return domain.supports(kind, stored);
	}

	@Override
	public AuthenticationResult authenticate(Credential credential) {
		if (credential == null) {
			return AuthenticationResult.refused("no credential");
		}
		if (credential instanceof ProofCredential) {
			// the framework runs the proof against findStoredCredential
			return AuthenticationResult.unsupported("a proof is checked by the framework from the stored value");
		}
		if (credential instanceof PasswordCredential || domain.supports(credential.getClass(), null)) {
			LoginResult result = domain.authenticate(credential);
			switch (result.getOutcome()) {
			case AUTHENTICATED:
				try {
					ParleyPrincipal principal = findPrincipal(EntityId.of(result.getUser().getId()));
					if (principal == null) {
						return AuthenticationResult.refused("no longer active");
					}
					return AuthenticationResult.authenticated(principal, result.getMethod());
				} catch (UserRegistryUnavailableException e) {
					return AuthenticationResult.unavailable(e.getMessage());
				}
			case UNAVAILABLE:
				return AuthenticationResult.unavailable(result.getReason());
			case UNSUPPORTED:
				return AuthenticationResult.unsupported(result.getReason());
			default:
				return AuthenticationResult.refused(result.getReason());
			}
		}
		return AuthenticationResult.unsupported("not a kind of credential this registry checks");
	}

	@Override
	public StoredCredential findStoredCredential(String user, StoredCredentialType type)
			throws UserRegistryUnavailableException {
		return domain.findStored(user, type);
	}

	// ---------- reading, for logins and permission checks (active only) ----------

	private static final String ENTITY = "SELECT e.id, e.kind, e.name FROM iam_active_entity e WHERE e.domain_id = ? ";

	private ParleyPrincipal principalOf(Connection con, Row row) throws SQLException {
		Map<String, Object> attributes = new LinkedHashMap<>();
		try (PreparedStatement ps = con
				.prepareStatement("SELECT name, attribute_value FROM iam_attribute WHERE entity_id = ? ORDER BY name")) {
			ps.setString(1, row.id);
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					attributes.put(rs.getString(1), rs.getString(2));
				}
			}
		}
		return new BasicParleyPrincipal(EntityId.of(row.id), row.name, row.isGroup() ? UserRegistry.Kind.GROUP : UserRegistry.Kind.USER, attributes);
	}

	private Row activeByName(Connection con, String name) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(ENTITY + "AND e.name_key = ?")) {
			ps.setString(1, domain.getId());
			ps.setString(2, Db.key(name));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? new Row(rs.getString(1), rs.getString(2), rs.getString(3), true) : null;
			}
		}
	}

	private Row activeById(Connection con, String id) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(ENTITY + "AND e.id = ?")) {
			ps.setString(1, domain.getId());
			ps.setString(2, id);
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? new Row(rs.getString(1), rs.getString(2), rs.getString(3), true) : null;
			}
		}
	}

	@Override
	public ParleyPrincipal findPrincipal(String name) throws UserRegistryUnavailableException {
		if (name == null || name.isEmpty()) {
			return null;
		}
		return db.read(con -> {
			Row row = activeByName(con, name);
			return row == null ? null : principalOf(con, row);
		});
	}

	@Override
	public ParleyPrincipal findPrincipal(EntityId id) throws UserRegistryUnavailableException {
		if (id == null) {
			return null;
		}
		return db.read(con -> {
			Row row = activeById(con, id.getValue());
			return row == null ? null : principalOf(con, row);
		});
	}

	@Override
	public Set<ParleyPrincipal> findGroups(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		if (principal == null) {
			return Collections.emptySet();
		}
		return db.read(con -> {
			Row user = activeById(con, principal.getId().getValue());
			if (user == null || user.isGroup()) {
				return new LinkedHashSet<ParleyPrincipal>();
			}
			return groupsOf(con, user.id, true);
		});
	}

	private Set<ParleyPrincipal> groupsOf(Connection con, String userId, boolean activeOnly) throws SQLException {
		String sql = activeOnly
				? "SELECT g.id, g.kind, g.name FROM iam_membership m JOIN iam_active_entity g ON g.id = m.group_id "
						+ "WHERE m.user_id = ? ORDER BY g.name_key"
				: "SELECT g.id, g.kind, g.name FROM iam_membership m JOIN iam_entity g ON g.id = m.group_id "
						+ "WHERE m.user_id = ? AND g.active_key IS NOT NULL ORDER BY g.name_key";
		List<Row> rows = new ArrayList<>();
		try (PreparedStatement ps = con.prepareStatement(sql)) {
			ps.setString(1, userId);
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					rows.add(new Row(rs.getString(1), rs.getString(2), rs.getString(3), true));
				}
			}
		}
		Set<ParleyPrincipal> ret = new LinkedHashSet<>();
		for (Row row : rows) {
			ret.add(principalOf(con, row));
		}
		return ret;
	}

	@Override
	public Set<ParleyPrincipal> findMembers(ParleyPrincipal group) throws UserRegistryUnavailableException {
		if (group == null) {
			return Collections.emptySet();
		}
		return db.read(con -> {
			Row g = activeById(con, group.getId().getValue());
			Set<ParleyPrincipal> ret = new LinkedHashSet<>();
			if (g == null || !g.isGroup()) {
				return ret;
			}
			List<Row> rows = new ArrayList<>();
			try (PreparedStatement ps = con
					.prepareStatement("SELECT u.id, u.kind, u.name FROM iam_membership m JOIN iam_active_entity u "
							+ "ON u.id = m.user_id WHERE m.group_id = ? ORDER BY u.name_key")) {
				ps.setString(1, g.id);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						rows.add(new Row(rs.getString(1), rs.getString(2), rs.getString(3), true));
					}
				}
			}
			for (Row row : rows) {
				ret.add(principalOf(con, row));
			}
			return ret;
		});
	}

	@Override
	public Set<ParleyPrincipal> findByAttribute(String name, Object value) throws UserRegistryUnavailableException {
		if (name == null || value == null) {
			return Collections.emptySet();
		}
		String text = String.valueOf(value);
		return db.read(con -> {
			List<Row> rows = new ArrayList<>();
			try (PreparedStatement ps = con
					.prepareStatement("SELECT e.id, e.kind, e.name FROM iam_active_entity e JOIN iam_attribute a "
							+ "ON a.entity_id = e.id WHERE e.domain_id = ? AND a.name = ? AND a.attribute_value = ? "
							+ "ORDER BY e.name_key")) {
				ps.setString(1, domain.getId());
				ps.setString(2, name);
				ps.setString(3, text);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						rows.add(new Row(rs.getString(1), rs.getString(2), rs.getString(3), true));
					}
				}
			}
			Set<ParleyPrincipal> ret = new LinkedHashSet<>();
			for (Row row : rows) {
				ret.add(principalOf(con, row));
			}
			return ret;
		});
	}

	@Override
	public AuthorizationResult checkPermission(Requester requester, ParleyPermission needed, ProtectedResource resource) {
		ParleyPrincipal principal = requester.getPrincipal();
		if (principal == null) {
			return AuthorizationResult.denied("nobody logged in");
		}
		// What is granted here is about the whole server, so compare it with the server-wide form of what is needed
		ParleyPermission serverWide = needed.getResourceId() == null ? needed
				: new BasicParleyPermission(needed.getName(), null);
		try {
			List<String> held = db.read(con -> {
				Row user = activeById(con, principal.getId().getValue());
				List<String> ret = new ArrayList<>();
				if (user == null || user.isGroup()) {
					return ret;
				}
				try (PreparedStatement ps = con
						.prepareStatement("SELECT permission FROM iam_grant WHERE entity_id = ? OR entity_id IN "
								+ "(SELECT m.group_id FROM iam_membership m JOIN iam_active_entity g ON g.id = m.group_id "
								+ "WHERE m.user_id = ?)")) {
					ps.setString(1, user.id);
					ps.setString(2, user.id);
					try (ResultSet rs = ps.executeQuery()) {
						while (rs.next()) {
							ret.add(rs.getString(1));
						}
					}
				}
				return ret;
			});
			for (String name : held) {
				ParleyPermission permission = new BasicParleyPermission(name, null);
				if (permission.implies(serverWide)) {
					return AuthorizationResult.allowed(principal.getName() + " holds " + permission);
				}
			}
			return AuthorizationResult.denied(principal.getName() + " holds nothing that covers " + needed);
		} catch (UserRegistryUnavailableException e) {
			return AuthorizationResult.unavailable(e.getMessage());
		}
	}

	// ---------- reading, for managing (also users that are switched off) ----------

	private Row managed(Connection con, ParleyPrincipal principal) throws SQLException {
		if (principal == null) {
			return null;
		}
		try (PreparedStatement ps = con.prepareStatement(
				"SELECT e.id, e.kind, e.name, s.name FROM iam_entity e JOIN iam_status s ON s.id = e.status_id "
						+ "WHERE e.domain_id = ? AND e.id = ? AND e.active_key IS NOT NULL")) {
			ps.setString(1, domain.getId());
			ps.setString(2, principal.getId().getValue());
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? new Row(rs.getString(1), rs.getString(2), rs.getString(3), ACTIVE.equals(rs.getString(4)))
						: null;
			}
		}
	}

	@Override
	public Set<ParleyPrincipal> findDirectGroups(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		return db.read(con -> {
			Row user = managed(con, principal);
			if (user == null || user.isGroup()) {
				return new LinkedHashSet<ParleyPrincipal>();
			}
			return groupsOf(con, user.id, false);
		});
	}

	@Override
	public boolean isEnabled(ParleyPrincipal user) throws UserRegistryUnavailableException {
		if (user != null && user.getKind() != UserRegistry.Kind.USER) {
			return true; // a group has no on and off
		}
		return db.read(con -> {
			Row row = managed(con, user);
			return row != null && row.active;
		});
	}

	@Override
	public List<ParleyPrincipal> findPrincipals(String prefix, Kind kind, int limit)
			throws UserRegistryUnavailableException {
		String like = (prefix == null ? "" : escape(Db.key(prefix))) + "%";
		Kind wanted = kind == null ? Kind.ANY : kind;
		return db.read(con -> {
			String sql = "SELECT id, kind, name FROM iam_entity WHERE domain_id = ? AND active_key IS NOT NULL "
					+ "AND name_key LIKE ? ESCAPE '!'"
					+ (wanted == Kind.USER ? " AND kind = 'user'" : wanted == Kind.GROUP ? " AND kind = 'group'" : "")
					+ " ORDER BY name_key";
			List<Row> rows = new ArrayList<>();
			try (PreparedStatement ps = con.prepareStatement(sql)) {
				ps.setString(1, domain.getId());
				ps.setString(2, like);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next() && (limit <= 0 || rows.size() < limit)) {
						rows.add(new Row(rs.getString(1), rs.getString(2), rs.getString(3), true));
					}
				}
			}
			List<ParleyPrincipal> ret = new ArrayList<>();
			for (Row row : rows) {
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
		return db.read(con -> {
			Set<ParleyPermission> ret = new LinkedHashSet<>();
			Row row = managed(con, holder);
			if (row == null) {
				return ret;
			}
			try (PreparedStatement ps = con
					.prepareStatement("SELECT permission FROM iam_grant WHERE entity_id = ? ORDER BY permission")) {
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

	// ---------- who may change the domain ----------

	/**
	 * True for an active user of this domain who holds {@code admin}, directly or through a group.
	 * A group, a user that is switched off, one of another domain and null are refused.
	 */
	@Override
	public boolean canModify(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		if (principal == null) {
			return false;
		}
		if (UserRegistry.isSuperUser(principal)) {
			return true;
		}
		Requester asker = Requester.withoutAddress("registry")
				.loggedIn(AuthenticationResult.authenticated(principal, "registry"));
		AuthorizationResult result = checkPermission(asker, new BasicParleyPermission(StandardPermissions.ADMIN, null), null);
		if (result.getStatus() == AuthorizationResult.Status.UNAVAILABLE) {
			throw new UserRegistryUnavailableException(result.getReason());
		}
		return result.getStatus() == AuthorizationResult.Status.ALLOWED;
	}

	/**
	 * All the steps or none: a refusal (the principal can't change the domain) changes nothing and
	 * returns false. A step that can't work throws IllegalArgumentException and changes nothing.
	 * The passwords in the change set are not wiped here (the caller clears the change set).
	 */
	@Override
	public boolean apply(ParleyPrincipal principal, PrincipalChanges changes) throws UserRegistryUnavailableException {
		if (changes == null) {
			throw new IllegalArgumentException("No changes");
		}
		if (!canModify(principal)) {
			return false;
		}
		applyAll(changes);
		return true;
	}

	private void applyAll(PrincipalChanges changes) throws UserRegistryUnavailableException {
		if (changes == null || changes.isEmpty()) {
			return;
		}
		DomainChanges mine = new DomainChanges();
		try {
			for (PrincipalChanges.Step step : changes.getSteps()) {
				switch (step.getAction()) {
				case CREATE_USER:
					checkNotReserved(step.getName());
					mine.createUser(step.getName());
					break;
				case CREATE_GROUP:
					checkNotReserved(step.getName());
					mine.createGroup(step.getName());
					break;
				case DELETE:
					mine.delete(step.getName());
					break;
				case SET_ATTRIBUTE:
					mine.setAttribute(step.getName(), step.getAttribute(), step.getValue());
					break;
				case ADD_MEMBER:
					mine.addMember(step.getName(), step.getMember());
					break;
				case REMOVE_MEMBER:
					mine.removeMember(step.getName(), step.getMember());
					break;
				case SET_PASSWORD:
					mine.setPassword(step.getName(), step.getPassword());
					break;
				case REMOVE_PASSWORD:
					mine.removePassword(step.getName());
					break;
				case SET_ENABLED:
					mine.setEnabled(step.getName(), step.isEnabled());
					break;
				case GRANT:
					mine.grant(step.getName(), serverWide(step.getPermission()));
					break;
				case REVOKE:
					mine.revoke(step.getName(), serverWide(step.getPermission()));
					break;
				default:
					throw new IllegalArgumentException("Not a change this registry makes: " + step);
				}
			}
			domain.apply(mine);
		} finally {
			mine.clear();
		}
	}

	private static void checkNotReserved(String name) {
		if (name != null && name.trim().equalsIgnoreCase(UserRegistry.SUPER_USER.getName())) {
			throw new IllegalArgumentException("That name is reserved for the application: " + name);
		}
	}

	private static String serverWide(ParleyPermission permission) {
		if (permission == null || permission.getResourceId() != null) {
			throw new IllegalArgumentException(
					"This registry grants permissions for the whole server only: " + permission);
		}
		return permission.getName();
	}

	private ParleyPrincipal refreshed(String name) throws UserRegistryUnavailableException {
		return db.read(con -> {
			try (PreparedStatement ps = con.prepareStatement(
					"SELECT id, kind, name FROM iam_entity WHERE domain_id = ? AND active_key = ?")) {
				ps.setString(1, domain.getId());
				ps.setString(2, Db.key(name));
				try (ResultSet rs = ps.executeQuery()) {
					return rs.next() ? principalOf(con, new Row(rs.getString(1), rs.getString(2), rs.getString(3), true))
							: null;
				}
			}
		});
	}

	protected ParleyPrincipal createUser(String name) throws UserRegistryUnavailableException {
		applyAll(new PrincipalChanges().createUser(name));
		return refreshed(name);
	}

	protected ParleyPrincipal createGroup(String name) throws UserRegistryUnavailableException {
		applyAll(new PrincipalChanges().createGroup(name));
		return refreshed(name);
	}

	/** The name of a principal that is there (not deleted), or null */
	private String nameOf(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		Row row = db.read(con -> managed(con, principal));
		return row == null ? null : row.name;
	}

	private String requireName(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		String name = nameOf(principal);
		if (name == null) {
			throw new IllegalArgumentException("There is no such user or group: " + principal);
		}
		return name;
	}

	protected boolean deletePrincipal(ParleyPrincipal principal) throws UserRegistryUnavailableException {
		String name = nameOf(principal);
		if (name == null) {
			return false;
		}
		applyAll(new PrincipalChanges().delete(name));
		return true;
	}

	protected ParleyPrincipal setAttribute(ParleyPrincipal principal, String name, String value)
			throws UserRegistryUnavailableException {
		String holder = requireName(principal);
		applyAll(new PrincipalChanges().setAttribute(holder, name, value));
		return refreshed(holder);
	}

	private boolean isMember(ParleyPrincipal group, ParleyPrincipal member) throws UserRegistryUnavailableException {
		if (group == null || member == null) {
			return false;
		}
		return db.read(con -> {
			try (PreparedStatement ps = con
					.prepareStatement("SELECT 1 FROM iam_membership WHERE group_id = ? AND user_id = ?")) {
				ps.setString(1, group.getId().getValue());
				ps.setString(2, member.getId().getValue());
				try (ResultSet rs = ps.executeQuery()) {
					return rs.next();
				}
			}
		});
	}

	protected boolean addMember(ParleyPrincipal group, ParleyPrincipal member) throws UserRegistryUnavailableException {
		String groupName = requireName(group);
		String memberName = requireName(member);
		if (isMember(group, member)) {
			return false;
		}
		applyAll(new PrincipalChanges().addMember(groupName, memberName));
		return true;
	}

	protected boolean removeMember(ParleyPrincipal group, ParleyPrincipal member) throws UserRegistryUnavailableException {
		String groupName = requireName(group);
		String memberName = requireName(member);
		if (!isMember(group, member)) {
			return false;
		}
		applyAll(new PrincipalChanges().removeMember(groupName, memberName));
		return true;
	}

	protected void setPassword(ParleyPrincipal user, char[] password) throws UserRegistryUnavailableException {
		String name = requireName(user);
		applyAll(new PrincipalChanges().setPassword(name, password));
		if (password != null) {
			java.util.Arrays.fill(password, '\0');
		}
	}

	protected boolean removePassword(ParleyPrincipal user) throws UserRegistryUnavailableException {
		String name = requireName(user);
		boolean had = db.read(con -> {
			try (PreparedStatement ps = con.prepareStatement(
					"SELECT 1 FROM iam_credential WHERE user_id = ? AND credential_type = ?")) {
				ps.setString(1, user.getId().getValue());
				ps.setString(2, JdbcDomain.SCRAM);
				try (ResultSet rs = ps.executeQuery()) {
					return rs.next();
				}
			}
		});
		applyAll(new PrincipalChanges().removePassword(name));
		return had;
	}

	protected void setEnabled(ParleyPrincipal user, boolean enabled) throws UserRegistryUnavailableException {
		applyAll(new PrincipalChanges().setEnabled(requireName(user), enabled));
	}

	protected boolean grant(ParleyPrincipal holder, ParleyPermission permission) throws UserRegistryUnavailableException {
		String name = serverWide(permission);
		String who = requireName(holder);
		if (holds(holder, name)) {
			return false;
		}
		applyAll(new PrincipalChanges().grant(who, permission));
		return true;
	}

	protected boolean revoke(ParleyPrincipal holder, ParleyPermission permission) throws UserRegistryUnavailableException {
		String name = serverWide(permission);
		String who = requireName(holder);
		if (!holds(holder, name)) {
			return false;
		}
		applyAll(new PrincipalChanges().revoke(who, permission));
		return true;
	}

	private boolean holds(ParleyPrincipal holder, String permission) throws UserRegistryUnavailableException {
		return db.read(con -> {
			try (PreparedStatement ps = con.prepareStatement(
					"SELECT 1 FROM iam_grant WHERE entity_id = ? AND LOWER(permission) = ?")) {
				ps.setString(1, holder.getId().getValue());
				ps.setString(2, Db.key(permission));
				try (ResultSet rs = ps.executeQuery()) {
					return rs.next();
				}
			}
		});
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
