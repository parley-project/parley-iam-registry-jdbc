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

import us.bringardner.parley.iam.UserRegistry;

/**
 * One row of {@code iam_entity} as the registry reads it, with the name of its domain, before it is made into a
 * principal. It is a private detail of this package, not part of what the registry offers (decision 125).
 * <p>
 * The finders here read what is not deleted (what management sees), by the keys the database keeps unique:
 * (domain_id, active_key). What logins and permission checks read goes through the view {@code iam_active_entity}
 * instead, so it only sees what is switched on.
 */
final class Row {

	/** The domain_id every domain row has (decision 123) */
	static final String NIL_ID = "00000000-0000-0000-0000-000000000000";

	static final String USER = "user";
	static final String GROUP = "group";
	static final String DOMAIN = "domain";

	/** What a read of what is switched on starts with; add a WHERE clause to it */
	static final String ACTIVE = "SELECT e.id, e.kind, e.name, e.domain_id, d.name, 'active' FROM iam_active_entity e "
			+ "LEFT JOIN iam_entity d ON d.id = e.domain_id ";

	/** What a read of everything that is not deleted starts with; add AND ... to it */
	static final String MANAGED = "SELECT e.id, e.kind, e.name, e.domain_id, d.name, s.name FROM iam_entity e "
			+ "JOIN iam_status s ON s.id = e.status_id LEFT JOIN iam_entity d ON d.id = e.domain_id "
			+ "WHERE e.active_key IS NOT NULL ";

	final String id;
	final String kind;
	/** The name as it was given: a user's or group's own name, or a domain's name */
	final String name;
	final String domainId;
	/** The domain's own name; for a domain row, its own name */
	final String domainName;
	final String status;

	private Row(String id, String kind, String name, String domainId, String domainName, String status) {
		this.id = id;
		this.kind = kind;
		this.name = name;
		this.domainId = domainId;
		this.domainName = domainName == null ? name : domainName;
		this.status = status;
	}

	static Row of(ResultSet rs) throws SQLException {
		return new Row(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getString(6));
	}

	boolean isUser() {
		return USER.equals(kind);
	}

	boolean isGroup() {
		return GROUP.equals(kind);
	}

	boolean isDomain() {
		return DOMAIN.equals(kind);
	}

	boolean isOn() {
		return "active".equals(status);
	}

	/** @return {@code name@domain} for a user or a group, the domain's name for a domain */
	String fullName() {
		return isDomain() ? name : name + "@" + domainName;
	}

	UserRegistry.Kind principalKind() {
		return isDomain() ? UserRegistry.Kind.DOMAIN : isGroup() ? UserRegistry.Kind.GROUP : UserRegistry.Kind.USER;
	}

	@Override
	public String toString() {
		return kind + " " + fullName();
	}

	// ---------- finders: everything that is not deleted ----------

	/** @return the domain with this name, or null; a domain that is switched off is found */
	static Row domain(Connection con, String domainName) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(MANAGED + "AND e.domain_id = ? AND e.kind = 'domain' AND e.active_key = ?")) {
			ps.setString(1, NIL_ID);
			ps.setString(2, Db.key(domainName));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? of(rs) : null;
			}
		}
	}

	/** @return the user or group with this name in the domain, or null */
	static Row member(Connection con, Row domain, String localName) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(MANAGED + "AND e.domain_id = ? AND e.kind <> 'domain' AND e.active_key = ?")) {
			ps.setString(1, domain.id);
			ps.setString(2, Db.key(localName));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? of(rs) : null;
			}
		}
	}

	/** @return the row with this id, or null when there is none or it was deleted */
	static Row byId(Connection con, String id) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement(MANAGED + "AND e.id = ?")) {
			ps.setString(1, id);
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? of(rs) : null;
			}
		}
	}
}
