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
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.sql.DataSource;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.Status;

/**
 * The registry's one way to use the database: a connection for the length of one piece of work,
 * closed before anything else runs, and every SQLException reported as the registry being
 * unavailable (not as a refused login). Also caches the status table, which is small data.
 */
final class Db {

	/** One piece of work on one connection. */
	interface Work<T> {
		T run(Connection con) throws SQLException;
	}

	private final DataSource dataSource;
	private final Map<Integer, Status> statuses = new ConcurrentHashMap<>();

	Db(DataSource dataSource) {
		this.dataSource = dataSource;
	}

	/** @return the lower-case key a name is looked up by */
	static String key(String name) {
		return name.toLowerCase(Locale.ROOT);
	}

	<T> T read(Work<T> work) throws UserRegistryUnavailableException {
		try (Connection con = dataSource.getConnection()) {
			return work.run(con);
		} catch (SQLException e) {
			throw new UserRegistryUnavailableException("The user registry database can't be used: " + e.getMessage(), e);
		}
	}

	/** @return the status with this id; the table is read again once when the id is new */
	Status status(Connection con, int id) throws SQLException {
		Status s = statuses.get(id);
		if (s == null) {
			try (PreparedStatement ps = con.prepareStatement("SELECT id, name, description FROM iam_status");
					ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					statuses.put(rs.getInt(1), new Status(rs.getInt(1), rs.getString(2), rs.getString(3)));
				}
			}
			s = statuses.get(id);
			if (s == null) {
				throw new SQLException("iam_status has no row with id " + id);
			}
		}
		return s;
	}
}
