import React, { createContext, useContext, useState, useEffect } from 'react';
import { api } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('ai_soc_analyst');
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch {
        return null;
      }
    }
    return null;
  });

  const [token, setToken] = useState(() => localStorage.getItem('ai_soc_token') || null);

  const login = async (username, password) => {
    try {
      const data = await api.login({ username, password });
      const authToken = data.access_token || data.token;
      const userObj = {
        username: data.username,
        analyst_id: data.analyst_id,
        name: data.name,
        role: data.role,
        permissions: data.permissions || []
      };

      setUser(userObj);
      setToken(authToken);
      localStorage.setItem('ai_soc_analyst', JSON.stringify(userObj));
      localStorage.setItem('ai_soc_token', authToken);
      return { success: true, user: userObj };
    } catch (err) {
      return { success: false, error: err.message };
    }
  };

  const register = async ({ username, password, name, role }) => {
    try {
      const data = await api.register({
        username,
        password,
        name: name || username,
        role: role || 'ANALYST'
      });
      const authToken = data.access_token || data.token;
      const userObj = {
        username: data.username,
        analyst_id: data.analyst_id,
        name: data.name,
        role: data.role,
        permissions: data.permissions || []
      };

      setUser(userObj);
      setToken(authToken);
      localStorage.setItem('ai_soc_analyst', JSON.stringify(userObj));
      localStorage.setItem('ai_soc_token', authToken);
      return { success: true, user: userObj };
    } catch (err) {
      return { success: false, error: err.message };
    }
  };

  const logout = () => {
    setUser(null);
    setToken(null);
    localStorage.removeItem('ai_soc_analyst');
    localStorage.removeItem('ai_soc_token');
  };

  return (
    <AuthContext.Provider value={{ user, token, isAuthenticated: !!user, login, register, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
