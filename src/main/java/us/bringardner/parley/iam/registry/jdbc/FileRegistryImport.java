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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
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
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.permission.BasicParleyPermission;

/**
 * Reads a user file of {@code FileUserRegistry} (parley-net) into the database of a {@link JdbcUserRegistry}, once, to
 * move to the database (decision 132). It reads the file's format itself, so it needs nothing from parley-net.
 * <p>
 * What the file becomes:
 * <ol>
 * <li>Every {@code domain:} line is a domain, and so is every {@code @domain} on a user or group name. A name with no
 * {@code @domain} is in the default domain, which must then be given (decision 133).</li>
 * <li>Every {@code group:} line, and every group a user's {@code groups=} names, is a group; a user's {@code groups=}
 * makes it a member. A group and its members must be in one domain.</li>
 * <li>The permissions of a user line are grants to that user, for the whole server.</li>
 * <li>The other {@code key=val} entries are attributes; {@code enabled=false} switches the user off.</li>
 * <li>A plain text password is made into a password value, as {@code apply} does. A {@code {SCRAM-SHA-256}} value is
 * stored as it is, so the user keeps the password. A password with only a {@code {PBKDF2}} hash can't become one (the
 * password can't be recovered), so that user has no password until one is set; the report names them.</li>
 * </ol>
 * Everything is done in one transaction: when anything is wrong nothing is changed. It is meant for a registry with
 * none of these names yet; run again, it stops at the first name that exists.
 * <p>
 * Run it as {@code FileRegistryImport [--domain name] [--pool type] [--user name] [--password secret] [--check] file url}.
 * {@code --check} reads the file and reports, without opening the database. The password may be a
 * {@code @keychain:} style reference.
 */
public final class FileRegistryImport {

	private static final String HASH_PREFIX = "{PBKDF2}";
	private static final String SCRAM_SHA_256_PREFIX = "{SCRAM-SHA-256}";
	private static final String SCRAM_SHA_1_PREFIX = "{SCRAM-SHA-1}";
	private static final String GROUPS = "groups";
	private static final String ENABLED = "enabled";

	/** What was read from the file, or what was done with it */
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

		/** @return how many users kept a {@code {SCRAM-SHA-256}} value from the file */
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

	/** What the file holds, with every name complete (local@domain) and nothing yet checked against the database */
	private static final class Plan {
		final Map<String, Item> domains = new LinkedHashMap<>();
		final Map<String, Item> groups = new LinkedHashMap<>();
		final Map<String, UserItem> users = new LinkedHashMap<>();
	}

	private final ConnectionPool pool;
	private final String defaultDomain;

	/**
	 * @param pool the database; whoever opened it closes it
	 * @param defaultDomain the domain of a name with no {@code @domain}, or null when the file has none
	 */
	public FileRegistryImport(ConnectionPool pool, String defaultDomain) {
		this.pool = pool;
		this.defaultDomain = defaultDomain == null || defaultDomain.trim().isEmpty() ? null : defaultDomain.trim();
	}

	/**
	 * Put what is in the lines of a user file into the database, making the tables first when they are missing.
	 *
	 * @param lines the lines of the file
	 * @return what was done
	 * @throws IllegalArgumentException when the file has something this can't use, or a name is already in the database;
	 *         the message says all of it, and nothing was changed
	 * @throws UserRegistryUnavailableException when the database can't be used
	 */
	public Report load(List<String> lines) throws UserRegistryUnavailableException {
		Report report = new Report();
		Plan plan = parse(lines, defaultDomain, report);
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

	/** @return what the file holds, without opening a database; the same checks as {@link #load} that don't need one */
	public static Report check(List<String> lines, String defaultDomain) {
		Report report = new Report();
		parse(lines, defaultDomain == null || defaultDomain.trim().isEmpty() ? null : defaultDomain.trim(), report);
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

	// ------------------------------------------------------------------ reading the file

	private static Plan parse(List<String> lines, String defaultDomain, Report report) {
		Plan plan = new Plan();
		List<String> problems = new ArrayList<>();
		int number = 0;
		for (String raw : lines) {
			number++;
			String line = raw.trim();
			if (line.isEmpty() || line.startsWith("#")) {
				continue;
			}
			try {
				if (line.startsWith("domain:")) {
					String[] f = line.substring("domain:".length()).split("[,]", -1);
					Item d = domain(plan, f[0].trim(), problems, number);
					if (d != null && f.length > 1) {
						d.attributes.putAll(parameters(f[1]));
					}
				} else if (line.startsWith("group:")) {
					String[] f = line.substring("group:".length()).split("[,]", -1);
					Item g = group(plan, f[0].trim(), defaultDomain, problems, number);
					if (g != null && f.length > 1) {
						g.attributes.putAll(parameters(f[1]));
					}
				} else {
					user(plan, line, defaultDomain, report, problems, number);
				}
			} catch (IllegalArgumentException e) {
				problems.add("line " + number + ": " + e.getMessage());
			}
		}
		for (UserItem u : plan.users.values()) {
			for (String g : u.groups) {
				String domainOfGroup = g.substring(g.lastIndexOf('@') + 1);
				String domainOfUser = u.full.substring(u.full.lastIndexOf('@') + 1);
				if (!Db.key(domainOfGroup).equals(Db.key(domainOfUser))) {
					problems.add(u.full + " is in " + g + ", which is in another domain");
				}
			}
		}
		if (!problems.isEmpty()) {
			throw new IllegalArgumentException("The file can't be used, nothing was changed:\n" + String.join("\n", problems));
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

	/** @return the domain, made when this is the first time it is named; null when the name is no use */
	private static Item domain(Plan plan, String name, List<String> problems, int line) {
		if (name.isEmpty()) {
			return null;
		}
		String problem = Names.problemWithDomainName(name);
		if (problem != null) {
			problems.add("line " + line + ": " + problem);
			return null;
		}
		return plan.domains.computeIfAbsent(Db.key(name), k -> new Item(name));
	}

	/** @return the group, made when this is the first time it is named; null when the name is no use */
	private static Item group(Plan plan, String name, String defaultDomain, List<String> problems, int line) {
		String full = fullName(plan, name, defaultDomain, problems, line);
		return full == null ? null : plan.groups.computeIfAbsent(Db.key(full), k -> new Item(full));
	}

	/** @return local@domain, with the domain made as a domain of the plan; null when the name is no use */
	private static String fullName(Plan plan, String name, String defaultDomain, List<String> problems, int line) {
		Names n = Names.parse(name);
		if (n == null) {
			problems.add("line " + line + ": not a name: " + name);
			return null;
		}
		String domain = n.domain != null ? n.domain : defaultDomain;
		if (domain == null) {
			problems.add("line " + line + ": " + name + " has no @domain and no default domain was given");
			return null;
		}
		String problem = Names.problemWithMemberName(n.local);
		if (problem != null) {
			problems.add("line " + line + ": " + problem);
			return null;
		}
		if (domain(plan, domain, problems, line) == null) {
			return null;
		}
		return n.local + "@" + domain;
	}

	private static void user(Plan plan, String line, String defaultDomain, Report report, List<String> problems, int number) {
		String[] parts = line.split("[,]", -1);
		if (parts.length < 3) {
			return; // the file registry ignores such a line too
		}
		for (int i = 0; i < parts.length; i++) {
			parts[i] = parts[i].trim();
		}
		String full = fullName(plan, parts[0], defaultDomain, problems, number);
		if (full == null) {
			return;
		}
		if (plan.users.containsKey(Db.key(full))) {
			problems.add("line " + number + ": " + full + " is in the file twice");
			return;
		}
		UserItem u = new UserItem(full);
		plan.users.put(Db.key(full), u);
		String password = parts[1];
		if (password.startsWith(HASH_PREFIX)) {
			String[] fields = password.split(";");
			boolean sha1 = false;
			for (int i = 1; i < fields.length; i++) {
				String f = fields[i].trim();
				if (f.startsWith(SCRAM_SHA_256_PREFIX)) {
					ScramCredentials c = ScramCredentials.parse(f.substring(SCRAM_SHA_256_PREFIX.length()));
					if (c == null) {
						problems.add("line " + number + ": the SCRAM-SHA-256 value of " + full + " is not valid");
					} else {
						u.scram = c.format();
					}
				} else if (f.startsWith(SCRAM_SHA_1_PREFIX)) {
					sha1 = true;
				}
			}
			if (u.scram == null) {
				report.notes.add(full + " has no password: the file holds only a hash" + (sha1 ? " and SCRAM-SHA-1 values" : "")
						+ ", which this registry can't use; set a new one");
			}
		} else if (!password.isEmpty()) {
			u.plain = password;
		}
		for (String p : parts[2].split("[|]")) {
			p = p.trim();
			if (!p.isEmpty()) {
				u.permissions.add(p);
			}
		}
		if (parts.length > 3) {
			for (Map.Entry<String, String> e : parameters(parts[3]).entrySet()) {
				if (e.getKey().equals(ENABLED)) {
					u.enabled = !"false".equalsIgnoreCase(e.getValue());
				} else if (e.getKey().equals(GROUPS)) {
					for (String g : e.getValue().split(";")) {
						g = g.trim();
						if (!g.isEmpty()) {
							Item group = group(plan, g, defaultDomain, problems, number);
							if (group != null && !u.groups.contains(group.full)) {
								u.groups.add(group.full);
							}
						}
					}
				} else {
					u.attributes.put(e.getKey(), e.getValue());
				}
			}
		}
	}

	/** Reads {@code key=val|key=val} as the file registry does: an entry that isn't exactly one {@code =} is skipped */
	private static Map<String, String> parameters(String field) {
		Map<String, String> ret = new LinkedHashMap<>();
		for (String a1 : field.split("[|]")) {
			String[] a2 = a1.split("[=]");
			if (a2.length == 2) {
				ret.put(a2[0].trim(), a2[1].trim());
			}
		}
		return ret;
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
		List<String> lines = Arrays.asList(new String(Files.readAllBytes(Paths.get(rest.get(0))), StandardCharsets.UTF_8).split("[\n]"));
		Report report;
		try {
			if (check) {
				report = check(lines, domain);
			} else {
				report = run(lines, domain, poolType, rest.get(1), user, password);
			}
		} catch (IllegalArgumentException e) {
			System.err.println(e.getMessage());
			System.exit(1);
			return;
		}
		System.out.println((check ? "The file holds " : "Imported ") + report);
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

	private static Report run(List<String> lines, String domain, String poolType, String url, String user, String password)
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
			return new FileRegistryImport(pool, domain).load(lines);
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
