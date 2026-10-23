import client, { auth, getToken, setToken } from './api';

afterEach(() => {
  jest.restoreAllMocks();
  setToken(null);
});

test('logout revokes the server session before clearing the token', async () => {
  setToken('session-token');
  const post = jest.spyOn(client, 'post').mockImplementation(async () => {
    expect(getToken()).toBe('session-token');
    return { data: {} };
  });
  await auth.logout();
  expect(post).toHaveBeenCalledWith('/auth/logout');
  expect(getToken()).toBeNull();
});

test('logout retains the token when server revocation fails so it can be retried', async () => {
  setToken('session-token');
  jest.spyOn(client, 'post').mockRejectedValue(new Error('offline'));
  await expect(auth.logout()).rejects.toThrow('offline');
  expect(getToken()).toBe('session-token');
});

test('password change replaces the revoked token with the new server session', async () => {
  setToken('old-session');
  const user = { id: 1 };
  const post = jest.spyOn(client, 'post').mockResolvedValue({ data: { access_token: 'new-session', user } });
  await expect(auth.changePassword('old-password', 'new-password')).resolves.toEqual(user);
  expect(post).toHaveBeenCalledWith('/auth/password', { old_password: 'old-password', new_password: 'new-password' });
  expect(getToken()).toBe('new-session');
});

test('rejected password change preserves the existing session', async () => {
  setToken('old-session');
  jest.spyOn(client, 'post').mockRejectedValue(new Error('incorrect current password'));
  await expect(auth.changePassword('incorrect', 'new-password')).rejects.toThrow('incorrect current password');
  expect(getToken()).toBe('old-session');
});
