import { createBrowserRouter } from "react-router-dom";

// the route table of a React app
const router = createBrowserRouter([
  { path: "/", element: <Home /> },
  { path: "/dashboard", element: <Dashboard />, children: [
      { path: "reports", element: <Reports /> },
      { path: "reports/:reportId", element: <Report /> },
  ]},
  { path: "/admin/users/:id/edit", element: <EditUser /> },
  { path: "*", element: <NotFound /> },
]);

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path='/settings' element={<Settings />} />
      <Route path="/blog/:slug" element={<Post />} />
    </Routes>
  );
}
