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
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import us.bringardner.parley.files.credentials.CredentialRequest;
import us.bringardner.parley.files.credentials.Credentials;
import us.bringardner.parley.files.jdbcfile.pool.ConnectionPool;
import us.bringardner.parley.files.jdbcfile.pool.ConnectionPools;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.permission.BasicParleyPermission;

/**
 * Copies the users, groups and domains of any {@link UserRegistry}, such as the {@code FileUserRegistry} of parley-net,
 * into the database of a {@link JdbcUserRegistry}, once, to move to the database (decision 134). It reads the source
 * only through the {@link UserRegistry} interface, so it knows nothing of the file's format and needs nothing from
 * parley-net.
 * <p>
 * What the source becomes:
 * <ol>
 * <li>Every domain the source has is a domain, and so is every {@code @domain} on a user or group name. A name with no
 * {@code @domain} is in the default domain, which must then be given (decision 133).</li>
 * <li>Every group the source has, and every group a user is directly in, is a group, with its members. A member from
 * another domain than its group is left out and named in the report (decision 135).</li>
 * <li>A permission a user holds for the whole server is a grant to that user. One for a single resource can't be kept
 * and stops the import.</li>
 * <li>Attributes are copied; a user that is switched off stays switched off.</li>
 * <li>A user whose password the source keeps in plain text gets a password value made from it, as {@code apply}
 * does. A user whose source holds SCRAM-SHA-256 credentials keeps them as they are, so the password is kept (decision
 * 132). A user with neither has no password until one is set; the report names them.</li>
 * </ol>
 * Everything is done in one transaction: when anything is wrong nothing is changed. It is meant for a registry with
 * none of these names yet; run again, it stops at the first name that exists.
 * <p>
 * Run it as {@code FileRegistryImport [--domain name] [--pool type] [--user name] [--password secret] [--check] file url}.
 * The source is the {@value #SOURCE_CLASS} reading {@code file}. {@code --check} reads the source and reports, without
 * opening the database. The password may be a {@code @keychain:} style reference.
 */
public final class FileRegistryImport {

	/** The class the program reads the file with; it is found by name so this module needs no dependency on parley-net */
	public static final String SOURCE_CLASS = "us.bringardner.parley.net.server.FileUserRegistry";

	/** What was read from the source, or what was done with it */
	public static final class Report {
		private int domains;
		private int groups;
		private int users;
		private int passwords;
		private int carriedPasswords;
		private final List<String> notes = new ArrayList<>();

		public int getDomains() {
			return domains;
		}

		public int getGroups() {
			return groups;
		}

		public int getUsers() {
			return users;
		}

		/** @return how many users got a password value made from plain text */
		public int getPasswords() {
			return passwords;
		}

		/** @return how many users kept SCRAM-SHA-256 credentials from the source */
		public int getCarriedPasswords() {
			return carriedPasswords;
		}

		/** @return what the person who ran this should know, such as the users who have no password */
		public List<String> getNotes() {
			return Collections.unmodifiableList(notes);
		}

		@Override
		public String toString() {
			return domains + " domains, " + groups + " groups, " + users + " users; " + passwords + " passwords made from plain text, "
					+ carriedPasswords + " SCRAM values kept";
		}
	}

	private static class Item {
		final String full;
		final Map<String, String> attributes = new LinkedHashMap<>();

		Item(String full) {
			this.full = full;
		}
	}

	private static final class UserItem extends Item {
		String plain;
		String scram;
		boolean enabled = true;
		final List<String> permissions = new ArrayList<>();
		final List<String> groups = new ArrayList<>();

		UserItem(String full) {
			super(full);
		}
	}

	/** What the source holds, with every name complete (local@domain) and nothing yet checked against the database */
	private static final class Plan {
		final Map<String, Item> domains = new LinkedHashMap<>();
		final Map<String, Item> groups = new LinkedHashMap<>();
		final Map<String, UserItem> users = new LinkedHashMap<>();
		final List<String> problems = new ArrayList<>();
	}

	private final UserRegistry source;
	private final String defaultDomain;

	/**
	 * @param source the registry to copy from; whoever opened it closes it
	 * @param defaultDomain the domain of a name with no {@code @domain}, or null when the source has none
	 */
	public FileRegistryImport(UserRegistry source, String defaultDomain) {
		if (source == null) {
			throw new IllegalArgumentException("No source registry");
		}
		this.source = source;
		this.defaultDomain = defaultDomain == null || defaultDomain.trim().isEmpty() ? null : defaultDomain.trim();
	}

	/**
	 * Reads the source and reports what {@link #load} would do, without opening a database.
	 *
	 * @throws IllegalArgumentException when the source has something this can't use; the message says all of it
	 * @throws UserRegistryUnavailableException when the source can't be read
	 */
	public Report check() throws UserRegistryUnavailableException {
		Report report = new Report();
		read(report);
		return report;
	}

	/**
	 * Copies the source into the database, making the tables first when they are missing.
	 *
	 * @param pool the database; whoever opened it closes it
	 * @return what was done
	 * @throws IllegalArgumentException when the source has something this can't use, or a name is already in the
	 *         database; the message says all of it, and nothing was changed
	 * @throws UserRegistryUnavailableException when the source or the database can't be used
	 */
	public Report load(ConnectionPool pool) throws UserRegistryUnavailableException {
		Report report = new Report();
		Plan plan = read(report);
		Db db = new Db(pool, JdbcUserRegistry.MIN_SCRAM_ITERATIONS);
		db.read(con -> {
			try {
				IamSchema.install(con, true);
			} catch (IOException e) {
				throw new SQLException("The registry's DDL can't be read: " + e.getMessage(), e);
			}
			return Boolean.TRUE;
		});
		RegistryWriter writer = new RegistryWriter(db, defaultDomain, Collections.singletonList(JdbcUserRegistry.DEFAULT_MECHANISMS));
		PrincipalChanges changes = steps(plan);
		db.write(con -> {
			for (PrincipalChanges.Step step : changes.getSteps()) {
				writer.run(con, step);
			}
			for (UserItem user : plan.users.values()) {
				if (user.scram != null) {
					writer.storeScram(con, writer.find(con, user.full), user.scram);
				}
			}
			return Boolean.TRUE;
		});
		return report;
	}

	private static PrincipalChanges steps(Plan plan) {
		PrincipalChanges c = new PrincipalChanges();
		for (Item d : plan.domains.values()) {
			c.createDomain(d.full);
		}
		for (Item g : plan.groups.values()) {
			c.createGroup(g.full);
		}
		for (UserItem u : plan.users.values()) {
			c.createUser(u.full);
		}
		for (UserItem u : plan.users.values()) {
			for (String g : u.groups) {
				c.addMember(g, u.full);
			}
		}
		for (Item i : all(plan)) {
			for (Map.Entry<String, String> a : i.attributes.entrySet()) {
				c.setAttribute(i.full, a.getKey(), a.getValue());
			}
		}
		for (UserItem u : plan.users.values()) {
			for (String p : u.permissions) {
				c.grant(u.full, new BasicParleyPermission(p, null));
			}
			if (u.plain != null) {
				c.setPassword(u.full, u.plain.toCharArray());
			}
			if (!u.enabled) {
				c.setEnabled(u.full, false);
			}
		}
		return c;
	}

	private static List<Item> all(Plan plan) {
		List<Item> ret = new ArrayList<>(plan.domains.values());
		ret.addAll(plan.groups.values());
		ret.addAll(plan.users.values());
		return ret;
	}

	// ------------------------------------------------------------------ reading the source

	private Plan read(Report report) throws UserRegistryUnavailableException {
		Plan plan = new Plan();
		for (ParleyPrincipal d : source.findDomains()) {
			Item item = domain(plan, d.getName());
			if (item != null) {
				copyAttributes(d, item);
			}
		}
		for (ParleyPrincipal g : source.findPrincipals("", UserRegistry.Kind.GROUP, 0)) {
			Item item = group(plan, g.getName());
			if (item != null) {
				copyAttributes(g, item);
			}
		}
		for (ParleyPrincipal p : source.findPrincipals("", UserRegistry.Kind.USER, 0)) {
			user(plan, p, report);
		}
		for (UserItem u : plan.users.values()) {
			// a group holds members of its own domain only (decision 127): another domain's member is left out, and said so
			String domainOfUser = u.full.substring(u.full.lastIndexOf('@') + 1);
			for (java.util.Iterator<String> it = u.groups.iterator(); it.hasNext();) {
				String g = it.next();
				if (!Db.key(g.substring(g.lastIndexOf('@') + 1)).equals(Db.key(domainOfUser))) {
					it.remove();
					report.notes.add(u.full + " was not added to " + g + ": a group holds members of its own domain only");
				}
			}
		}
		if (!plan.problems.isEmpty()) {
			throw new IllegalArgumentException("The source can't be used, nothing was changed:\n" + String.join("\n", plan.problems));
		}
		report.domains = plan.domains.size();
		report.groups = plan.groups.size();
		report.users = plan.users.size();
		for (UserItem u : plan.users.values()) {
			if (u.plain != null) {
				report.passwords++;
			} else if (u.scram != null) {
				report.carriedPasswords++;
			}
		}
		return plan;
	}

	private static void copyAttributes(ParleyPrincipal from, Item to) {
		for (String name : from.getAttributeNames()) {
			Object value = from.getAttribute(name);
			if (value != null) {
				to.attributes.put(name, String.valueOf(value));
			}
		}
	}

	/** @return the domain, made when this is the first time it is named; null when the name is no use */
	private Item domain(Plan plan, String name) {
		String problem = Names.problemWithDomainName(name);
		if (problem != null) {
			plan.problems.add(problem);
			return null;
		}
		return plan.domains.computeIfAbsent(Db.key(name), k -> new Item(name));
	}

	/** @return the group, made when this is the first time it is named; null when the name is no use */
	private Item group(Plan plan, String name) {
		String full = fullName(plan, name);
		return full == null ? null : plan.groups.computeIfAbsent(Db.key(full), k -> new Item(full));
	}

	/** @return local@domain, with the domain made as a domain of the plan; null when the name is no use */
	private String fullName(Plan plan, String name) {
		Names n = Names.parse(name);
		if (n == null) {
			plan.problems.add("Not a name: " + name);
			return null;
		}
		String domain = n.domain != null ? n.domain : defaultDomain;
		if (domain == null) {
			plan.problems.add(name + " has no @domain and no default domain was given");
			return null;
		}
		String problem = Names.problemWithMemberName(n.local);
		if (problem != null) {
			plan.problems.add(problem);
			return null;
		}
		if (domain(plan, domain) == null) {
			return null;
		}
		return n.local + "@" + domain;
	}

	private void user(Plan plan, ParleyPrincipal principal, Report report) throws UserRegistryUnavailableException {
		String full = fullName(plan, principal.getName());
		if (full == null) {
			return;
		}
		if (plan.users.containsKey(Db.key(full))) {
			plan.problems.add(full + " is in the source twice");
			return;
		}
		UserItem u = new UserItem(full);
		plan.users.put(Db.key(full), u);
		copyAttributes(principal, u);
		u.enabled = source.isEnabled(principal);
		for (ParleyPrincipal g : source.findDirectGroups(principal)) {
			Item group = group(plan, g.getName());
			if (group != null && !u.groups.contains(group.full)) {
				u.groups.add(group.full);
			}
		}
		for (ParleyPermission p : source.findGrants(principal)) {
			if (p.getResourceId() != null) {
				plan.problems.add(full + " holds " + p.getName() + " for one resource, which this registry can't keep");
			} else {
				u.permissions.add(p.getName());
			}
		}
		// plain text first: a source that has the password can also derive SCRAM from it, with a salt of its own choosing
		StoredCredential plain = source.findStoredCredential(principal.getName(), StoredCredentialType.PLAIN_TEXT);
		if (plain != null && plain.getValue() instanceof String && !((String) plain.getValue()).isEmpty()) {
			u.plain = (String) plain.getValue();
			return;
		}
		StoredCredential scram = source.findStoredCredential(principal.getName(), StoredCredentialType.SCRAM_SHA_256);
		if (scram != null && scram.getValue() instanceof ScramCredentials) {
			u.scram = ((ScramCredentials) scram.getValue()).format();
			return;
		}
		report.notes.add(full + " has no password: " + (u.enabled ? "the source holds none this registry can use (a hash alone can't be)"
				: "the user is switched off, and the source gives no password for one") + "; set a new one");
	}

	// ------------------------------------------------------------------ the program

	public static void main(String[] args) throws Exception {
		String domain = null;
		String poolType = null;
		String user = null;
		String password = null;
		boolean check = false;
		List<String> rest = new ArrayList<>();
		for (int i = 0; i < args.length; i++) {
			switch (args[i]) {
			case "--domain":
				domain = value(args, ++i);
				break;
			case "--pool":
				poolType = value(args, ++i);
				break;
			case "--user":
				user = value(args, ++i);
				break;
			case "--password":
				password = value(args, ++i);
				break;
			case "--check":
				check = true;
				break;
			default:
				rest.add(args[i]);
			}
		}
		if (rest.size() != (check ? 1 : 2)) {
			System.err.println("Usage: FileRegistryImport [--domain name] [--pool type] [--user name] [--password secret] [--check] file"
					+ (check ? "" : " url"));
			System.exit(2);
		}
		Report report;
		try (UserRegistry source = openSource(rest.get(0))) {
			FileRegistryImport tool = new FileRegistryImport(source, domain);
			report = check ? tool.check() : run(tool, poolType, rest.get(1), user, password);
		} catch (IllegalArgumentException e) {
			System.err.println(e.getMessage());
			System.exit(1);
			return;
		}
		System.out.println((check ? "The source holds " : "Imported ") + report);
		for (String note : report.getNotes()) {
			System.out.println("Note: " + note);
		}
	}

	private static String value(String[] args, int i) {
		if (i >= args.length) {
			throw new IllegalArgumentException("Missing the value of " + args[i - 1]);
		}
		return args[i];
	}

	/** The registry that reads this file, made as every registry is: by name, then initialized from the settings */
	private static UserRegistry openSource(String file) throws IOException {
		System.setProperty(UserRegistry.PROPERTY_REGISTRY + ".file", file);
		try {
			UserRegistry source = (UserRegistry) Class.forName(SOURCE_CLASS).getDeclaredConstructor().newInstance();
			source.initialize(UserRegistry.DEFAULT_PROPERTY_PREFIX);
			return source;
		} catch (ReflectiveOperationException e) {
			throw new IOException("Can't make " + SOURCE_CLASS + " (is parley-net on the class path?): " + e, e);
		}
	}

	private static Report run(FileRegistryImport tool, String poolType, String url, String user, String password)
			throws IOException, UserRegistryUnavailableException {
		String secret = null;
		if (password != null) {
			char[] pw = Credentials.secret(password, new CredentialRequest("jdbc", "password", null, user));
			secret = new String(pw);
			Arrays.fill(pw, '\0');
		}
		try {
			ConnectionPool pool = ConnectionPools.getConnectionPool(poolType, url, user, secret);
			if (!pool.awaitStart(JdbcUserRegistry.DEFAULT_POOL_START_MS)) {
				throw new UserRegistryUnavailableException("The connection pool did not start in " + JdbcUserRegistry.DEFAULT_POOL_START_MS + " ms");
			}
			return tool.load(pool);
		} catch (SQLException e) {
			throw new UserRegistryUnavailableException("Can't open the database " + url + ": " + e.getMessage(), e);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new UserRegistryUnavailableException("Interrupted while the connection pool was starting", e);
		} finally {
			ConnectionPools.removeConnectionPool(poolType, url, user, secret);
		}
	}
}
