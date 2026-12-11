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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.PrincipalChanges.Step;

/**
 * Makes the steps of a {@link PrincipalChanges} on one open connection, so {@link JdbcUserRegistry#apply} can
 * make a whole set in one transaction. It checks that a step can work (names, lengths, what the name points at); it
 * does not check who asked, which the registry has already done.
 * <p>
 * The application keeps what the database does not (decision 124): a member is a user or a group of the same domain
 * as its group, a credential belongs to a user, a grant to a user or a group.
 */
final class RegistryWriter {

	static final int MAX_ATTRIBUTE_NAME = 320;
	static final int MAX_ATTRIBUTE_VALUE = 4000;
	static final int MAX_PERMISSION = 255;

	/** A user's primary group is an attribute that holds the id of the group (decision 48) */
	static final String PRIMARY_GROUP = "primary_group";
	static final String SCRAM = "scram-sha-256";

	private final Db db;
	private final String defaultDomain;
	private final List<String> mechanisms;

	/**
	 * @param db the database
	 * @param defaultDomain the domain a bare name belongs to, or null for none
	 * @param mechanisms the authentication mechanisms a new domain gets
	 */
	RegistryWriter(Db db, String defaultDomain, List<String> mechanisms) {
		this.db = db;
		this.defaultDomain = defaultDomain;
		this.mechanisms = mechanisms;
	}

	void run(Connection con, Step step) throws SQLException {
		try {
			switch (step.getAction()) {
			case CREATE_DOMAIN:
				createDomain(con, step.getName());
				break;
			case CREATE_USER:
				createMember(con, Row.USER, step.getName());
				break;
			case CREATE_GROUP:
				createMember(con, Row.GROUP, step.getName());
				break;
			case DELETE: {
				Row row = find(con, step.getName());
				if (row != null) {
					delete(con, row);
				}
				break;
			}
			case SET_ATTRIBUTE:
				setAttribute(con, require(con, step.getName()), step.getAttribute(), step.getValue());
				break;
			case ADD_MEMBER: {
				Row group = requireGroup(con, step.getName());
				addMember(con, group, requireMember(con, group, step.getMember()));
				break;
			}
			case REMOVE_MEMBER: {
				Row group = requireGroup(con, step.getName());
				removeMember(con, group, requireMember(con, group, step.getMember()));
				break;
			}
			case SET_PASSWORD:
				setPassword(con, requireUser(con, step.getName()), step.getPassword());
				break;
			case REMOVE_PASSWORD:
				removePassword(con, requireUser(con, step.getName()));
				break;
			case SET_ENABLED:
				setEnabled(con, require(con, step.getName()), step.isEnabled());
				break;
			case GRANT:
				grant(con, requireHolder(con, step.getName()), serverWide(step));
				break;
			case REVOKE:
				revoke(con, requireHolder(con, step.getName()), serverWide(step));
				break;
			default:
				throw new IllegalArgumentException("Not a change this registry makes");
			}
		} catch (IllegalArgumentException e) {
			throw new IllegalArgumentException(step + ": " + e.getMessage(), e);
		}
	}

	// ------------------------------------------------------------------ finding what a step names

	/**
	 * What a name points at: {@code local@domain} is a user or group of that domain; a bare name is a user or group of
	 * the default domain when there is one, otherwise (or when there is no such member) a domain.
	 *
	 * @return the row, or null when there is none
	 */
	Row find(Connection con, String name) throws SQLException {
		Names n = Names.parse(name);
		if (n == null) {
			return null;
		}
		if (n.domain != null) {
			Row domain = Row.domain(con, n.domain);
			return domain == null ? null : Row.member(con, domain, n.local);
		}
		if (defaultDomain != null) {
			Row domain = Row.domain(con, defaultDomain);
			Row member = domain == null ? null : Row.member(con, domain, n.local);
			if (member != null) {
				return member;
			}
		}
		return Row.domain(con, n.local);
	}

	private Row require(Connection con, String name) throws SQLException {
		Row row = find(con, name);
		if (row == null) {
			throw new IllegalArgumentException("No user, group or domain named " + name);
		}
		return row;
	}

	private Row requireUser(Connection con, String name) throws SQLException {
		Row row = require(con, name);
		if (!row.isUser()) {
			throw new IllegalArgumentException(name + " is a " + row.kind + ", not a user");
		}
		return row;
	}

	private Row requireGroup(Connection con, String name) throws SQLException {
		Row row = require(con, name);
		if (!row.isGroup()) {
			throw new IllegalArgumentException(name + " is a " + row.kind + ", not a group");
		}
		return row;
	}

	/** A holder of grants is a user or a group */
	private Row requireHolder(Connection con, String name) throws SQLException {
		Row row = require(con, name);
		if (row.isDomain()) {
			throw new IllegalArgumentException("A domain holds no permissions: " + name);
		}
		return row;
	}

	/** A member is named in full, or by its own name in the group's domain */
	private Row requireMember(Connection con, Row group, String name) throws SQLException {
		Row row;
		if (name.indexOf('@') >= 0) {
			row = find(con, name);
		} else {
			row = Row.member(con, Row.byId(con, group.domainId), name);
		}
		if (row == null || row.isDomain()) {
			throw new IllegalArgumentException("No user or group named " + name);
		}
		return row;
	}

	// ------------------------------------------------------------------ steps

	private void createDomain(Connection con, String name) throws SQLException {
		String problem = Names.problemWithDomainName(name);
		if (problem != null) {
			throw new IllegalArgumentException(problem);
		}
		if (Row.domain(con, name) != null) {
			throw new IllegalArgumentException("There is already a domain named " + name);
		}
		String id = UUID.randomUUID().toString();
		insertEntity(con, id, Row.NIL_ID, Row.DOMAIN, name);
		for (String mechanism : mechanisms) {
			update(con, "INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES (?, ?)", id, mechanism);
		}
	}

	private void createMember(Connection con, String kind, String name) throws SQLException {
		Names n = Names.parse(name);
		if (n == null) {
			throw new IllegalArgumentException("Not a name: " + name);
		}
		String domainName = n.domain != null ? n.domain : defaultDomain;
		if (domainName == null) {
			throw new IllegalArgumentException("The name needs a domain (name@domain); this registry has no default domain");
		}
		String problem = Names.problemWithMemberName(n.local);
		if (problem != null) {
			throw new IllegalArgumentException(problem);
		}
		Row domain = Row.domain(con, domainName);
		if (domain == null) {
			throw new IllegalArgumentException("There is no domain named " + domainName);
		}
		Row taken = Row.member(con, domain, n.local);
		if (taken != null) {
			throw new IllegalArgumentException("The name " + name + " is already used by a " + taken.kind);
		}
		insertEntity(con, UUID.randomUUID().toString(), domain.id, kind, n.local);
	}

	private void insertEntity(Connection con, String id, String domainId, String kind, String name) throws SQLException {
		update(con, "INSERT INTO iam_entity (id, domain_id, kind, name, name_key, active_key, status_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
				id, domainId, kind, name, Db.key(name), Db.key(name), db.statusId(con, "active"));
	}

	/** Deleting keeps the row (its name can be used again) and removes what hangs on it; a domain takes its users and groups along */
	private void delete(Connection con, Row row) throws SQLException {
		if (row.isDomain()) {
			List<Row> inside = new ArrayList<>();
			try (PreparedStatement ps = con.prepareStatement(Row.MANAGED + "AND e.domain_id = ? AND e.kind <> 'domain'")) {
				ps.setString(1, row.id);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						inside.add(Row.of(rs));
					}
				}
			}
			for (Row r : inside) {
				markDeleted(con, r);
			}
		}
		markDeleted(con, row);
	}

	private void markDeleted(Connection con, Row row) throws SQLException {
		update(con, "DELETE FROM iam_membership WHERE user_id = ? OR group_id = ?", row.id, row.id);
		update(con, "DELETE FROM iam_grant WHERE entity_id = ?", row.id);
		update(con, "DELETE FROM iam_credential WHERE user_id = ?", row.id);
		if (row.isGroup()) {
			update(con, "DELETE FROM iam_attribute WHERE name = ? AND attribute_value = ?", PRIMARY_GROUP, row.id);
		}
		update(con, "UPDATE iam_entity SET status_id = ?, active_key = NULL WHERE id = ?", db.statusId(con, "deleted"), row.id);
	}

	private void setAttribute(Connection con, Row row, String attribute, String value) throws SQLException {
		if (attribute.length() > MAX_ATTRIBUTE_NAME) {
			throw new IllegalArgumentException("The attribute name is longer than " + MAX_ATTRIBUTE_NAME + " characters");
		}
		if (value != null && value.length() > MAX_ATTRIBUTE_VALUE) {
			throw new IllegalArgumentException("The attribute value is longer than " + MAX_ATTRIBUTE_VALUE + " characters");
		}
		String stored = value;
		if (PRIMARY_GROUP.equals(attribute)) {
			if (!row.isUser()) {
				throw new IllegalArgumentException("Only a user has a primary group");
			}
			if (value != null) {
				Row group = requireGroup(con, value.indexOf('@') >= 0 ? value : value + "@" + row.domainName);
				if (!isMember(con, row.id, group.id)) {
					throw new IllegalArgumentException(row.fullName() + " is not in the group " + value);
				}
				stored = group.id;
			}
		}
		if (stored == null) {
			update(con, "DELETE FROM iam_attribute WHERE entity_id = ? AND name = ?", row.id, attribute);
		} else if (update(con, "UPDATE iam_attribute SET attribute_value = ? WHERE entity_id = ? AND name = ?", stored, row.id,
				attribute) == 0) {
			update(con, "INSERT INTO iam_attribute (entity_id, name, attribute_value) VALUES (?, ?, ?)", row.id, attribute, stored);
		}
	}

	private boolean isMember(Connection con, String memberId, String groupId) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement("SELECT 1 FROM iam_membership WHERE user_id = ? AND group_id = ?")) {
			ps.setString(1, memberId);
			ps.setString(2, groupId);
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next();
			}
		}
	}

	private void addMember(Connection con, Row group, Row member) throws SQLException {
		if (!member.domainId.equals(group.domainId)) {
			throw new IllegalArgumentException(member.fullName() + " is not in the domain of " + group.fullName());
		}
		if (member.isGroup() && (member.id.equals(group.id) || descendants(con, member.id).contains(group.id))) {
			throw new IllegalArgumentException("Putting " + member.fullName() + " in " + group.fullName() + " would make a loop");
		}
		if (!isMember(con, member.id, group.id)) {
			update(con, "INSERT INTO iam_membership (user_id, group_id) VALUES (?, ?)", member.id, group.id);
		}
	}

	/** The ids of everything in this group, directly or through groups in it */
	private Set<String> descendants(Connection con, String groupId) throws SQLException {
		Set<String> seen = new HashSet<>();
		List<String> todo = new ArrayList<>();
		todo.add(groupId);
		while (!todo.isEmpty()) {
			String next = todo.remove(todo.size() - 1);
			try (PreparedStatement ps = con.prepareStatement("SELECT user_id FROM iam_membership WHERE group_id = ?")) {
				ps.setString(1, next);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						if (seen.add(rs.getString(1))) {
							todo.add(rs.getString(1));
						}
					}
				}
			}
		}
		return seen;
	}

	private void removeMember(Connection con, Row group, Row member) throws SQLException {
		update(con, "DELETE FROM iam_membership WHERE user_id = ? AND group_id = ?", member.id, group.id);
		// a user's primary group is one of its groups (decision 48)
		update(con, "DELETE FROM iam_attribute WHERE entity_id = ? AND name = ? AND attribute_value = ?", member.id, PRIMARY_GROUP,
				group.id);
	}

	private void setPassword(Connection con, Row user, char[] password) throws SQLException {
		storeScram(con, user, ScramPassword.create(password, db.getScramIterations()).format());
	}

	/** Stores a password value that is already made, in place of any the user has (a user has one password value, decision 63) */
	void storeScram(Connection con, Row user, String value) throws SQLException {
		removePassword(con, user);
		try (PreparedStatement ps = con.prepareStatement(
				"INSERT INTO iam_credential (id, user_id, credential_type, credential_value, created) VALUES (?, ?, ?, ?, ?)")) {
			ps.setString(1, UUID.randomUUID().toString());
			ps.setString(2, user.id);
			ps.setString(3, SCRAM);
			ps.setString(4, value);
			ps.setTimestamp(5, new Timestamp(System.currentTimeMillis()));
			ps.executeUpdate();
		}
	}

	private void removePassword(Connection con, Row user) throws SQLException {
		update(con, "DELETE FROM iam_credential WHERE user_id = ? AND credential_type = ?", user.id, SCRAM);
	}

	private void setEnabled(Connection con, Row row, boolean enabled) throws SQLException {
		if (row.isGroup()) {
			throw new IllegalArgumentException("A group has no on and off");
		}
		update(con, "UPDATE iam_entity SET status_id = ? WHERE id = ?", db.statusId(con, enabled ? "active" : "inactive"), row.id);
	}

	private static String serverWide(Step step) {
		if (step.getPermission().getResourceId() != null) {
			throw new IllegalArgumentException("This registry grants permissions for the whole server only: " + step.getPermission());
		}
		String name = step.getPermission().getName();
		if (name.length() > MAX_PERMISSION) {
			throw new IllegalArgumentException("The permission name is longer than " + MAX_PERMISSION + " characters");
		}
		return name;
	}

	private void grant(Connection con, Row holder, String permission) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement("SELECT 1 FROM iam_grant WHERE entity_id = ? AND LOWER(permission) = ?")) {
			ps.setString(1, holder.id);
			ps.setString(2, Db.key(permission));
			try (ResultSet rs = ps.executeQuery()) {
				if (rs.next()) {
					return;
				}
			}
		}
		update(con, "INSERT INTO iam_grant (entity_id, permission) VALUES (?, ?)", holder.id, permission);
	}

	private void revoke(Connection con, Row holder, String permission) throws SQLException {
		update(con, "DELETE FROM iam_grant WHERE entity_id = ? AND LOWER(permission) = ?", holder.id, Db.key(permission));
	}

	/** @return how many rows the statement changed */
	private static int update(Connection con, String sql, Object... values) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(sql)) {
			for (int i = 0; i < values.length; i++) {
				if (values[i] instanceof Integer) {
					ps.setInt(i + 1, (Integer) values[i]);
				} else {
					ps.setString(i + 1, (String) values[i]);
				}
			}
			return ps.executeUpdate();
		}
	}
}
