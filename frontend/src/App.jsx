import { useState } from 'react'
import LoginScreen from './LoginScreen'
import SiemDashboard from './SiemDashboard'

export default function App() {
  const [token, setToken] = useState(null)

  return token
    ? <SiemDashboard token={token} onLogout={() => setToken(null)} />
    : <LoginScreen onSuccess={(newToken) => setToken(newToken)} />
}
