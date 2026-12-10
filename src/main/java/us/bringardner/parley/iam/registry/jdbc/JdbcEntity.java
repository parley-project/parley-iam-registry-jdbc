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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.Domain;
import us.bringardner.parley.iam.domain.DomainEntity;
import us.bringardner.parley.iam.domain.Status;

/** What a user and a group read from the database in the same way: attributes and grants. */
abstract class JdbcEntity implements DomainEntity {

	final Db db;
	final JdbcDomain domain;
	private final String id;
	private final String name;
	private final Status status;

	JdbcEntity(Db db, JdbcDomain domain, String id, String name, Status status) {
		this.db = db;
		this.domain = domain;
		this.id = id;
		this.name = name;
		this.status = status;
	}

	@Override
	public String getId() {
		return id;
	}

	@Override
	public String getName() {
		return name;
	}

	@Override
	public Domain getDomain() {
		return domain;
	}

	@Override
	public Status getStatus() {
		return status;
	}

	@Override
	public Map<String, String> getAttributes() throws UserRegistryUnavailableException {
		return db.read(con -> {
			Map<String, String> ret = new LinkedHashMap<>();
			try (PreparedStatement ps = con
					.prepareStatement("SELECT name, attribute_value FROM iam_attribute WHERE entity_id = ? ORDER BY name")) {
				ps.setString(1, id);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						ret.put(rs.getString(1), rs.getString(2));
					}
				}
			}
			return Collections.unmodifiableMap(ret);
		});
	}

	@Override
	public Set<String> getPermissions() throws UserRegistryUnavailableException {
		return db.read(con -> {
			Set<String> ret = new LinkedHashSet<>();
			try (PreparedStatement ps = con
					.prepareStatement("SELECT permission FROM iam_grant WHERE entity_id = ? ORDER BY permission")) {
				ps.setString(1, id);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						ret.add(rs.getString(1));
					}
				}
			}
			return Collections.unmodifiableSet(ret);
		});
	}

	@Override
	public boolean equals(Object other) {
		return other instanceof JdbcEntity && ((JdbcEntity) other).id.equals(id);
	}

	@Override
	public int hashCode() {
		return id.hashCode();
	}

	@Override
	public String toString() {
		return name + "@" + domain.getName();
	}

	/** Reads the columns id, kind, name, status_id that every entity query selects. */
	static JdbcEntity from(Db db, JdbcDomain domain, java.sql.Connection con, ResultSet rs) throws SQLException {
		String entityId = rs.getString(1);
		String kind = rs.getString(2);
		String entityName = rs.getString(3);
		Status s = db.status(con, rs.getInt(4));
		return "group".equals(kind) ? new JdbcGroup(db, domain, entityId, entityName, s)
				: new JdbcUser(db, domain, entityId, entityName, s);
	}
}
