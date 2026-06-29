import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import AnalyzerPage from './pages/AnalyzerPage';
import HomePage from './pages/HomePage';
import TestPage from'./pages/TestPage';

function App() {
    return (
        <Router>
            <Routes>
                <Route path="/" element={<HomePage />} />
                <Route path="/analyze" element={<AnalyzerPage />} />
                <Route path="/test" element={<TestPage/>} />
            </Routes>
        </Router>
    );
}

export default App;