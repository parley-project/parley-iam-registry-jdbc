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
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

import org.hsqldb.jdbc.JDBCDataSource;

/**
 * A database of its own in memory. It holds one connection open so the database lives as long as the test does, and
 * shuts the database down when it is closed, so a test leaves nothing behind.
 */
final class TestDb implements AutoCloseable {

	private final String url = "jdbc:hsqldb:mem:t" + UUID.randomUUID().toString().replace("-", "");
	private final Connection keepAlive;
	private final JDBCDataSource dataSource = new JDBCDataSource();

	TestDb() throws SQLException {
		keepAlive = DriverManager.getConnection(url, "SA", "");
		dataSource.setUrl(url);
		dataSource.setUser("SA");
		dataSource.setPassword("");
	}

	String url() {
		return url;
	}

	JDBCDataSource dataSource() {
		return dataSource;
	}

	int count(String sql) throws SQLException {
		try (Statement st = keepAlive.createStatement(); ResultSet rs = st.executeQuery(sql)) {
			rs.next();
			return rs.getInt(1);
		}
	}

	void update(String sql) throws SQLException {
		try (Statement st = keepAlive.createStatement()) {
			st.executeUpdate(sql);
		}
	}

	@Override
	public void close() throws SQLException {
		try (Statement st = keepAlive.createStatement()) {
			st.executeUpdate("SHUTDOWN");
		} finally {
			keepAlive.close();
		}
	}
}
